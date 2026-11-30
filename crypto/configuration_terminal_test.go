package crypto

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"enkv.sh/core/contract"
	"enkv.sh/crypto/internal/custody"
)

type configurationTerminalScript struct {
	mu                             sync.Mutex
	responses                      [][]byte
	current                        []byte
	output                         bytes.Buffer
	begins, flushes, closes, reads int
	writeErr                       error
	maxRead                        int
	unsupported, noModeReply       bool
	publicPaste                    string
	publicRetry                    string
	nextReadErr                    error
	beginErr                       error
	flushErrorAt                   int
	promptErrorAt                  int
	prompts                        int
}

func (s *configurationTerminalScript) Begin(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.begins++
	return s.beginErr
}
func (s *configurationTerminalScript) WritePublic(_ context.Context, b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.output.Write(b)
	if s.writeErr != nil {
		return s.writeErr
	}
	switch string(b) {
	case "\x1b[?2004h\x1b[?2004$p":
		if s.noModeReply {
			s.nextReadErr = context.DeadlineExceeded
		} else if s.unsupported {
			s.current = append(s.current, '?')
		} else {
			s.current = append(s.current, []byte("\x1b[?2004;1$y")...)
		}
	case "Paste ENKV, then press Return: ":
		s.current = append(s.current, s.publicPaste...)
		s.publicPaste = s.publicRetry
	case "\x1b[6n":
		s.current = append(s.current, []byte("\x1b[1;1R")...)
	case "Secret value: ", "Confirm secret value: ":
		s.prompts++
		if s.promptErrorAt == s.prompts {
			return io.ErrClosedPipe
		}
		if len(s.responses) > 0 {
			s.current = append(s.current, s.responses[0]...)
			s.responses = s.responses[1:]
		}
	}
	return nil
}
func (s *configurationTerminalScript) ReadContext(ctx context.Context, b []byte) (int, error) {
	s.mu.Lock()
	s.reads++
	if err := s.nextReadErr; err != nil {
		s.nextReadErr = nil
		s.mu.Unlock()
		return 0, err
	}
	if len(s.current) > 0 {
		if s.maxRead > 0 && len(b) > s.maxRead {
			b = b[:s.maxRead]
		}
		n := copy(b, s.current)
		s.current = s.current[n:]
		s.mu.Unlock()
		return n, nil
	}
	s.mu.Unlock()
	<-ctx.Done()
	return 0, ctx.Err()
}
func (s *configurationTerminalScript) Read([]byte) (int, error) { return 0, io.EOF }
func (s *configurationTerminalScript) FlushInput() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.current)
	s.current = nil
	s.flushes++
	if s.flushErrorAt == s.flushes {
		return io.ErrClosedPipe
	}
	return nil
}
func (s *configurationTerminalScript) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closes++
	clear(s.current)
	s.current = nil
	return nil
}

// full_only: false
func TestConfigurationInputTerminalConfirmation(t *testing.T) {
	target, key := configurationInputFixture(t)
	input := &configurationTerminalScript{responses: [][]byte{[]byte("hello\r"), []byte("hello\r")}}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	body, err := SealConfigurationInput(ctx, target, input, ConfigurationInputOptions{MaximumRawLength: 65536})
	if err != nil {
		t.Fatal("terminal preparation refused", err)
	}
	envelope, err := contract.DecodeSealedInputEnvelope(body)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, key, envelope.AuthorityWrap.RSACiphertext, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(packet)
	plain, err := custody.OpenSealedInput(envelope.Core, envelope, packet[36:])
	defer clear(plain)
	if err != nil || !bytes.Equal(plain, []byte("hello")) || input.begins != 1 || input.closes != 1 {
		t.Fatal("terminal did not seal one separately confirmed entry", input.begins, input.closes)
	}
	output := input.output.String()
	if strings.Contains(output, "hello") || !strings.Contains(output, "***") {
		t.Fatal("terminal mask or custody differs")
	}
}

// full_only: false
func TestConfigurationInputTerminalEntries(t *testing.T) {
	paste := func(s string) []byte { return []byte("\x1b[200~" + s + "\x1b[201~\r") }
	for _, tc := range []struct {
		name      string
		responses [][]byte
		want      []byte
		prompts   int
		split     int
	}{
		{"empty", [][]byte{[]byte("\r"), []byte("\r")}, []byte{}, 2, 0},
		{"split-multiline-final-newline", [][]byte{paste("first\n\nlast\n"), paste("first\n\nlast\n")}, []byte("first\n\nlast\n"), 2, 1},
		{"backspace", [][]byte{[]byte("ab\x7fc\r"), []byte("ac\r")}, []byte("ac"), 2, 0},
		{"mismatch-then-match", [][]byte{[]byte("wrong\r"), []byte("different\r"), []byte("correct\r"), []byte("correct\r")}, []byte("correct"), 4, 0},
		{"same-read-tail", [][]byte{[]byte("wrong\rwrong\r"), []byte("correct\r"), []byte("correct\r")}, []byte("correct"), 3, 0},
		{"later-read-tail", [][]byte{[]byte("wrong\rwrong\r"), []byte("correct\r"), []byte("correct\r")}, []byte("correct"), 3, 1},
		{"second-tail", [][]byte{[]byte("wrong\r"), []byte("wrong\rtrailing\r"), []byte("correct\r"), []byte("correct\r")}, []byte("correct"), 4, 1},
		{"one-paste-cannot-confirm", [][]byte{paste("same\nsame\n"), []byte("same\r"), []byte("correct\r"), []byte("correct\r")}, []byte("correct"), 4, 0},
		{"escape-before-end", [][]byte{paste("a\x1b"), paste("a\x1b")}, []byte("a\x1b"), 2, 1},
		{"partial-end-before-end", [][]byte{paste("a\x1b[20"), paste("a\x1b[20")}, []byte("a\x1b[20"), 2, 1},
		{"clear-mask", [][]byte{[]byte("x\x7fy\r"), []byte("y\r")}, []byte("y"), 2, 1},
		{"escape-paste", [][]byte{paste("a\x1b[31mb"), paste("a\x1b[31mb")}, []byte("a\x1b[31mb"), 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			terminal := &configurationTerminalScript{responses: tc.responses, maxRead: tc.split}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			got, code := readConfigurationInputValue(ctx, terminal, ConfigurationInputOptions{MaximumRawLength: 65536})
			defer clear(got)
			if code != contract.CryptoSuccess || !bytes.Equal(got, tc.want) || terminal.prompts != tc.prompts || terminal.begins != 1 || terminal.flushes < 2 {
				t.Fatal("terminal entry or prompt transition differs", code, terminal.prompts, terminal.begins, terminal.flushes)
			}
			if len(tc.want) > 0 && bytes.Contains(terminal.output.Bytes(), tc.want) {
				t.Fatal("secret reached terminal output")
			}
		})
	}
}

// full_only: false
func TestConfigurationInputTerminalPublicFramingCheck(t *testing.T) {
	const framed = "\x1b[200~ENKV\x1b[201~"
	for _, tc := range []struct {
		name, proof string
		accept      bool
	}{
		{"framed", framed + "\r", true},
		{"empty-return-before-paste", "\r" + framed + "\r", true},
		{"wrong-then-right", "\x1b[200~OTHER\x1b[201~\r", true},
		{"typed", "ENKV", false},
		{"different-text", "\x1b[200~ENKX\x1b[201~", false},
		{"truncated", "\x1b[200~ENKV", false},
		{"missing-return", framed, false},
		{"extra-bytes", framed + "extra", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			terminal := &configurationTerminalScript{noModeReply: true, publicPaste: tc.proof, maxRead: 1, responses: [][]byte{[]byte("sample\r"), []byte("sample\r")}}
			if tc.name == "wrong-then-right" {
				terminal.publicRetry = framed + "\r"
			}
			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer cancel()
			value, code := readConfigurationInputValue(ctx, terminal, ConfigurationInputOptions{MaximumRawLength: 65536})
			defer clear(value)
			if !strings.Contains(terminal.output.String(), "Paste ENKV, then press Return: ") {
				t.Fatal("public paste check missing")
			}
			if tc.accept {
				if code != contract.CryptoSuccess || string(value) != "sample" || terminal.prompts != 2 {
					t.Fatal("framed public paste did not admit confirmation", code, terminal.prompts)
				}
			} else if code == contract.CryptoSuccess || value != nil || terminal.prompts != 0 {
				t.Fatal("unproved terminal accepted confidential input", code, terminal.prompts)
			}
		})
	}
}

// full_only: false
func TestConfigurationInputTerminalBoundsAndFailure(t *testing.T) {
	paste := func(s string) []byte { return []byte("\x1b[200~" + s + "\x1b[201~\r") }
	for _, tc := range []struct {
		name, first, second string
		limit               uint32
		base64              bool
		want                contract.CryptoResultCode
	}{
		{"raw-maximum", strings.Repeat("x", 65536), strings.Repeat("x", 65536), 65536, false, contract.CryptoSuccess},
		{"raw-one-over-first", strings.Repeat("x", 65537), "", 65536, false, contract.CryptoCapacityExceeded},
		{"raw-one-over-second", "x", strings.Repeat("x", 65537), 65536, false, contract.CryptoCapacityExceeded},
		{"remaining-budget", "abc", "abc", 3, false, contract.CryptoSuccess},
		{"remaining-budget-one-over", "abcd", "", 3, false, contract.CryptoCapacityExceeded},
		{"base64-maximum", strings.Repeat("eHh4", 21845) + "eA==", strings.Repeat("eHh4", 21845) + "eA==", 65536, true, contract.CryptoSuccess},
		{"base64-encoded-one-over", strings.Repeat("A", 87385), "", 65536, true, contract.CryptoCapacityExceeded},
		{"base64-decoded-one-over", strings.Repeat("A", 87383) + "=", strings.Repeat("A", 87383) + "=", 65536, true, contract.CryptoCapacityExceeded},
		{"base64-invalid", "YR==", "YR==", 65536, true, contract.CryptoInvalidInput},
		{"base64-newline", "YQ==\n", "YQ==\n", 65536, true, contract.CryptoInvalidInput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			terminal := &configurationTerminalScript{responses: [][]byte{paste(tc.first), paste(tc.second)}}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			got, code := readConfigurationInputValue(ctx, terminal, ConfigurationInputOptions{MaximumRawLength: tc.limit, Base64: tc.base64})
			defer clear(got)
			if code != tc.want || code == contract.CryptoSuccess && string(got) != tc.first || code != contract.CryptoSuccess && got != nil {
				t.Fatal("terminal value bound differs", code, tc.want)
			}
		})
	}
	for _, condition := range []string{"begin", "unsupported", "first-prompt", "second-prompt", "truncated-paste", "flush-before", "flush-after"} {
		t.Run(condition, func(t *testing.T) {
			terminal := &configurationTerminalScript{responses: [][]byte{[]byte("hello\r"), []byte("hello\r")}}
			switch condition {
			case "begin":
				terminal.beginErr = io.ErrClosedPipe
			case "unsupported":
				terminal.unsupported = true
			case "first-prompt":
				terminal.promptErrorAt = 1
			case "second-prompt":
				terminal.promptErrorAt = 2
			case "truncated-paste":
				terminal.responses[0] = []byte("\x1b[200~unterminated")
			case "flush-before":
				terminal.flushErrorAt = 1
			case "flush-after":
				terminal.flushErrorAt = 2
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
			defer cancel()
			got, code := readConfigurationInputValue(ctx, terminal, ConfigurationInputOptions{MaximumRawLength: 65536})
			if got != nil || code == contract.CryptoSuccess {
				t.Fatal("terminal failure returned private input", code)
			}
			if condition == "unsupported" && terminal.prompts != 0 {
				t.Fatal("unsupported framing prompted for a secret")
			}
			if bytes.Contains(terminal.output.Bytes(), []byte("hello")) {
				t.Fatal("terminal failure exposed input")
			}
		})
	}
}

// full_only: false
func TestConfigurationInputTerminalAdmissionAndCancellation(t *testing.T) {
	target, _ := configurationInputFixture(t)
	t.Run("admission", func(t *testing.T) {
		bad := target
		bad.FileIdentity = contract.ID{}
		terminal := &configurationTerminalScript{}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		body, err := SealConfigurationInput(ctx, bad, terminal, ConfigurationInputOptions{MaximumRawLength: 65536})
		if body != nil || err == nil || terminal.begins != 0 || terminal.reads != 0 || terminal.output.Len() != 0 || terminal.closes != 0 {
			t.Fatal("invalid target entered terminal custody")
		}
	})
	for _, prompt := range []int{1, 2} {
		t.Run(string(rune('0'+prompt)), func(t *testing.T) {
			terminal := &configurationTerminalScript{}
			if prompt == 2 {
				terminal.responses = [][]byte{[]byte("hello\r")}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
			defer cancel()
			body, err := SealConfigurationInput(ctx, target, terminal, ConfigurationInputOptions{MaximumRawLength: 65536})
			if body != nil || !errors.Is(err, context.DeadlineExceeded) || terminal.closes != 1 || terminal.prompts != prompt {
				t.Fatal("terminal cancellation lost its joined owner", terminal.closes, terminal.prompts, err)
			}
		})
	}
	if configurationTerminalMaximumPrivateBytes != 175090 {
		t.Fatal("terminal private buffer account changed")
	}
}
