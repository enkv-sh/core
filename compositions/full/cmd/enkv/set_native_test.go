//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"enkv.sh/compositions/configuration"
	compositionfull "enkv.sh/compositions/full"
	"enkv.sh/core/contract"
	"enkv.sh/crypto/testsupport/installedarchive"
	"golang.org/x/sys/unix"
)

type setNativeReadNotice struct {
	io.ReadCloser
	notice  io.Writer
	entered bool
}

func (r *setNativeReadNotice) Read(p []byte) (int, error) {
	if !r.entered {
		r.entered = true
		if _, err := r.notice.Write([]byte{1}); err != nil {
			return 0, err
		}
	}
	return r.ReadCloser.Read(p)
}

func setNativeJoinOnFailure(t *testing.T, child *exec.Cmd) {
	t.Helper()
	t.Cleanup(func() {
		if child.ProcessState != nil {
			return
		}
		if err := child.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Error("test child cleanup failed", err)
		}
		_ = child.Wait()
	})
}

func setNativeFlags(file *os.File) (int, error) {
	raw, err := file.SyscallConn()
	if err != nil {
		return 0, err
	}
	var flags int
	var controlErr error
	err = raw.Control(func(fd uintptr) { flags, controlErr = unix.FcntlInt(fd, unix.F_GETFL, 0) })
	return flags, errors.Join(err, controlErr)
}

// full_only: false
func TestSetNativePipeCancellationReleasesPair(t *testing.T) {
	if mode := os.Getenv("ENKV_SET_NATIVE_PIPE"); mode != "" {
		path := os.Getenv("ENKV_SET_NATIVE_SOURCE")
		if mode == "edit" {
			os.Exit(run([]string{"set", "--source", path, "--source-format", "json", "--name", "after-cancel", "--confidential=false", "--json"}, os.Stdout, os.Stderr))
		}
		notice := os.NewFile(3, "input-read-notice")
		before, err := setNativeFlags(os.Stdin)
		if err != nil {
			os.Exit(90)
		}
		duration := 2 * time.Second
		if mode == "signal" {
			duration = 10 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), duration)
		defer cancel()
		code := runSetWithSetter(ctx, []string{"--source", path, "--source-format", "json", "--name", "cancelled", "--json"}, os.Stdin, os.Stdout, os.Stderr, func(ctx context.Context, path string, format configuration.Format, name string, input io.ReadCloser, options compositionfull.SetOptions) (*compositionfull.SetResult, error) {
			return compositionfull.SetConfiguration(ctx, path, format, name, &setNativeReadNotice{ReadCloser: input, notice: notice}, options)
		})
		after, flagsErr := setNativeFlags(os.Stdin)
		_, statErr := os.Stdin.Stat()
		if code != 3 || flagsErr != nil || statErr != nil || before != after {
			fmt.Fprintf(os.Stderr, "native return code=%d flags_before=%d flags_after=%d flags_available=%t original_open=%t\n", code, before, after, flagsErr == nil, statErr == nil)
			os.Exit(91)
		}
		if _, err := notice.Write([]byte{2}); err != nil {
			os.Exit(92)
		}
		os.Exit(0)
	}
	for _, mode := range []string{"deadline", "signal"} {
		t.Run(mode, func(t *testing.T) { setNativePipeCase(t, mode) })
	}
}

func setNativePipeCase(t *testing.T, mode string) {
	t.Helper()
	path, _, _, _ := setCommandPreparedSource(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var source struct{ Generated string }
	if json.Unmarshal(before, &source) != nil {
		t.Fatal("fixture source invalid")
	}
	generatedPath := filepath.Join(filepath.Dir(path), source.Generated)
	generated, err := os.ReadFile(generatedPath)
	if err != nil {
		t.Fatal(err)
	}
	input, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer closeCommandTestFile(t, input)
	defer closeCommandTestFile(t, writer)
	notice, noticeWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer closeCommandTestFile(t, notice)
	defer closeCommandTestFile(t, noticeWriter)
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, binary, "-test.run=^TestSetNativePipeCancellationReleasesPair$")
	child.Env = append(os.Environ(), "ENKV_SET_NATIVE_PIPE="+mode, "ENKV_SET_NATIVE_SOURCE="+path)
	child.Stdin = input
	child.ExtraFiles = []*os.File{noticeWriter}
	var output, diagnostic bytes.Buffer
	child.Stdout, child.Stderr = &output, &diagnostic
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	setNativeJoinOnFailure(t, child)
	if err := notice.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var event [1]byte
	if _, err := io.ReadFull(notice, event[:]); err != nil || event[0] != 1 {
		t.Fatal("native input read did not start", err)
	}
	if mode == "signal" {
		if err := child.Process.Signal(os.Interrupt); err != nil {
			t.Fatal("native input cancellation signal failed", err)
		}
	}
	waitErr := child.Wait()
	if waitErr != nil {
		t.Fatal("cancellation did not join idle inherited stdin while writer remained open", waitErr, diagnostic.String())
	}
	if _, err := io.ReadFull(notice, event[:]); err != nil || event[0] != 2 {
		t.Fatal("input modes or original descriptor were not restored", err)
	}
	current, err := os.ReadFile(path)
	currentGenerated, generatedErr := os.ReadFile(generatedPath)
	if err != nil || generatedErr != nil || !bytes.Equal(current, before) || !bytes.Equal(currentGenerated, generated) {
		t.Fatal("cancelled collection changed the original pair")
	}
	if !json.Valid(output.Bytes()) || bytes.Contains(output.Bytes(), []byte("Secret value")) || bytes.Contains(diagnostic.Bytes(), []byte("Secret value")) || bytes.Contains(output.Bytes(), []byte("Paste ENKV, then press Return")) || bytes.Contains(diagnostic.Bytes(), []byte("Paste ENKV, then press Return")) {
		t.Fatal("stream cancellation lost its safe result")
	}
	editCtx, editCancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer editCancel()
	edit := exec.CommandContext(editCtx, binary, "-test.run=^TestSetNativePipeCancellationReleasesPair$")
	edit.Env = append(os.Environ(), "ENKV_SET_NATIVE_PIPE=edit", "ENKV_SET_NATIVE_SOURCE="+path)
	edit.Stdin = bytes.NewBufferString("next process exact value\n")
	if body, err := edit.CombinedOutput(); err != nil || !json.Valid(body) {
		t.Fatal("next process could not edit the released pair", err)
	}
	pair, err := configuration.Capture(t.Context(), path, configuration.JSON)
	if err != nil {
		t.Fatal(err)
	}
	model, parseErr := configuration.Parse(t.Context(), pair)
	closeErr := pair.Close()
	if parseErr != nil || closeErr != nil || len(model.Entries) != 1 || model.Entries[0].Name != "after-cancel" || !bytes.Equal(model.Entries[0].Plain, []byte("next process exact value\n")) {
		t.Fatal("next process lost exact edit after cancellation", parseErr, closeErr)
	}
}

type setTerminalObservation struct {
	bytes      []byte
	prompts    int
	confirms   int
	probes     int
	challenges int
	err        error
}

func setNativeEmulator(master *os.File, mode string, expected []byte, done chan<- setTerminalObservation) {
	var result setTerminalObservation
	defer func() { done <- result }()
	var scratch [128]byte
	for len(result.bytes) < 32768 {
		n, err := master.Read(scratch[:])
		for _, b := range scratch[:n] {
			result.bytes = append(result.bytes, b)
			output := result.bytes
			var input []byte
			publicChallenge := false
			switch {
			case bytes.HasSuffix(output, []byte("\x1b[?2004$p")):
				result.probes++
				if strings.HasPrefix(mode, "challenge-") {
					if mode == "challenge-early-input" {
						if _, err := master.Write([]byte("early synthetic input\r")); err != nil {
							result.err = err
							return
						}
					}
					continue
				}
				input = []byte("\x1b[?2004;1$y")
				if mode == "unsupported" {
					input = []byte("\x1b[?2004;0$y")
				}
			case bytes.HasSuffix(output, []byte("\x1b[6n")):
				input = []byte("\x1b[1;1R")
				firstTail := mode == "tail-first-later" && result.prompts == 1 && result.confirms == 0
				secondTail := mode == "tail-second-later" && result.prompts == 1 && result.confirms == 1
				if firstTail || secondTail {
					if _, err := master.Write([]byte("unexplained synthetic tail")); err != nil {
						result.err = err
						return
					}
				}
			case bytes.HasSuffix(output, []byte("Paste ENKV, then press Return: ")):
				result.challenges++
				publicChallenge = true
				switch mode {
				case "challenge-paste", "challenge-early-input":
					input = []byte("\x1b[200~ENKV\x1b[201~\r")
				case "challenge-empty-return":
					input = []byte("\r\x1b[200~ENKV\x1b[201~\r")
				case "challenge-wrong-retry":
					input = []byte("\x1b[200~ENKV\x1b[201~\r")
					if result.challenges == 1 {
						input = []byte("\x1b[200~ENKX\x1b[201~\r")
					}
				case "challenge-unframed":
					input = []byte("ENKV\r")
				case "challenge-cancel":
					input = []byte{3}
				}
			case bytes.HasSuffix(output, []byte("Secret value: ")):
				result.prompts++
				if mode == "unsupported" {
					continue
				}
				if mode == "deadline-first" {
					continue
				}
				if mode == "signal-first" || mode == "signal-first-readonly" || mode == "suspend-first" {
					input = []byte("partial-cancelled-secret\x03")
					if mode == "suspend-first" {
						input[len(input)-1] = 26
					}
				} else {
					input = setNativeTerminalEntry(mode, expected, false, result.prompts)
				}
			case bytes.HasSuffix(output, []byte("Confirm secret value: ")):
				result.confirms++
				if mode == "deadline-second" {
					continue
				}
				if mode == "signal-second" || mode == "suspend-second" {
					input = []byte("partial-cancelled-secret\x03")
					if mode == "suspend-second" {
						input[len(input)-1] = 26
					}
				} else {
					input = setNativeTerminalEntry(mode, expected, true, result.confirms)
				}
			}
			if len(input) > 0 {
				if publicChallenge && bytes.Contains(input, []byte("\x1b[200~")) && input[len(input)-1] == '\r' {
					if _, err := master.Write(input[:len(input)-1]); err != nil {
						result.err = err
						return
					}
					time.Sleep(time.Millisecond)
					if _, err := master.Write([]byte{'\r'}); err != nil {
						result.err = err
						return
					}
					continue
				}
				if (mode == "paste" || mode == "challenge-paste") && bytes.HasPrefix(input, []byte("\x1b[200~")) {
					for _, piece := range [][]byte{input[:2], input[2:5], input[5 : len(input)-4], input[len(input)-4:]} {
						if _, writeErr := master.Write(piece); writeErr != nil {
							result.err = writeErr
							return
						}
						time.Sleep(time.Millisecond)
					}
					continue
				}
				if _, writeErr := master.Write(input); writeErr != nil {
					result.err = writeErr
					return
				}
			}
		}
		if err != nil {
			result.err = err
			return
		}
	}
	result.err = io.ErrShortBuffer
}

func setNativeTerminalEntry(mode string, value []byte, confirmation bool, attempt int) []byte {
	if mode == "mismatch" && confirmation && attempt == 1 {
		return []byte("different private confirmation\r")
	}
	if mode == "first-over" || mode == "base64-first-over" || (mode == "second-over" || mode == "base64-second-over") && confirmation {
		value = append(bytes.Clone(value), 'x')
	}
	if mode == "tail-first" && !confirmation && attempt == 1 || mode == "tail-second" && confirmation && attempt == 1 {
		return append(append(bytes.Clone(value), '\r'), []byte("unexplained synthetic tail")...)
	}
	if mode == "paste" || strings.HasPrefix(mode, "challenge-") || mode == "maximum" || mode == "first-over" || mode == "second-over" || strings.HasPrefix(mode, "base64-") {
		body := append([]byte("\x1b[200~"), value...)
		return append(body, []byte("\x1b[201~\r")...)
	}
	return append(bytes.Clone(value), '\r')
}

// full_only: false
func TestSetNativeTerminalConfirmationAndCancellation(t *testing.T) {
	if mode := os.Getenv("ENKV_SET_NATIVE_TERMINAL"); mode != "" {
		path := os.Getenv("ENKV_SET_NATIVE_SOURCE")
		originalModes, modesErr := setNativeTerminalModes(os.Stdin)
		originalFlags, flagsErr := setNativeFlags(os.Stdin)
		if modesErr != nil || flagsErr != nil {
			os.Exit(94)
		}
		args := []string{"--source", path, "--source-format", "json", "--name", "terminal-value", "--json"}
		if strings.HasPrefix(mode, "base64-") {
			args = append(args, "--base64")
		}
		if mode == "preflight-refusal" {
			args[1] = path + ".missing"
		}
		var code int
		if mode == "signal-first" || mode == "signal-first-readonly" || mode == "signal-second" || mode == "suspend-first" || mode == "suspend-second" {
			code = runSet(args, os.Stdin, os.Stdout, os.Stderr)
		} else {
			duration := 10 * time.Second
			if mode == "deadline-first" || mode == "deadline-second" {
				duration = 2 * time.Second
			}
			ctx, cancel := context.WithTimeout(context.Background(), duration)
			code = runSetContext(ctx, args, os.Stdin, os.Stdout, os.Stderr)
			cancel()
		}
		restoredModes, restoreModesErr := setNativeTerminalModes(os.Stdin)
		restoredFlags, restoreFlagsErr := setNativeFlags(os.Stdin)
		receipt := os.NewFile(3, "terminal-restoration")
		restored := restoreModesErr == nil && restoreFlagsErr == nil && *originalModes == *restoredModes && originalFlags == restoredFlags
		if restored {
			restored = setNativePendingInputEmpty(os.Stdin, originalModes, originalFlags)
		}
		restoration := struct {
			Restored                        bool
			Code, BeforeFlags, AfterFlags   int
			ModesEqual, ModeRead, FlagsRead bool
		}{restored, code, originalFlags, restoredFlags, restoreModesErr == nil && *originalModes == *restoredModes, restoreModesErr == nil, restoreFlagsErr == nil}
		if err := json.NewEncoder(receipt).Encode(restoration); err != nil {
			os.Exit(95)
		}
		if mode == "signal-first" || mode == "signal-first-readonly" || mode == "signal-second" || mode == "suspend-first" || mode == "suspend-second" || mode == "deadline-first" || mode == "deadline-second" || mode == "unsupported" || mode == "challenge-unframed" || mode == "challenge-cancel" {
			if code == 3 {
				os.Exit(0)
			}
			os.Exit(93)
		}
		if mode == "first-over" || mode == "second-over" || mode == "base64-first-over" || mode == "base64-second-over" || mode == "preflight-refusal" {
			if code == 2 {
				os.Exit(0)
			}
			os.Exit(96)
		}
		os.Exit(code)
	}
	for _, mode := range []string{"keyboard", "keyboard-readonly", "paste", "mismatch", "signal-first", "signal-first-readonly", "signal-second", "suspend-first", "suspend-second", "deadline-first", "deadline-second", "maximum", "first-over", "second-over", "base64-maximum", "base64-first-over", "base64-second-over", "unsupported", "challenge-paste", "challenge-unframed", "challenge-cancel", "challenge-empty-return", "challenge-wrong-retry", "challenge-early-input", "tail-first", "tail-second", "tail-first-later", "tail-second-later", "preflight-refusal"} {
		t.Run(mode, func(t *testing.T) {
			path, _, _, _ := setCommandPreparedSource(t)
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var source struct{ Generated string }
			if json.Unmarshal(original, &source) != nil {
				t.Fatal("invalid prepared source")
			}
			generatedPath := filepath.Join(filepath.Dir(path), source.Generated)
			originalGenerated, err := os.ReadFile(generatedPath)
			if err != nil {
				t.Fatal(err)
			}
			master, slavePath := setNativeTerminal(t)
			slave, err := os.OpenFile(slavePath, os.O_RDWR|unix.O_NOCTTY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer closeCommandTestFile(t, slave)
			modes, err := setNativeTerminalModes(slave)
			if err != nil || modes.Lflag&unix.ECHO == 0 {
				t.Fatal("terminal fixture must start with echo enabled", err)
			}
			inputSlave := slave
			if mode == "keyboard-readonly" || mode == "signal-first-readonly" {
				modes.Lflag &^= unix.ISIG
				if err := setNativeSetTerminalModes(slave, modes); err != nil {
					t.Fatal(err)
				}
				inputSlave, err = os.OpenFile(slavePath, os.O_RDONLY|unix.O_NOCTTY, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer closeCommandTestFile(t, inputSlave)
			}
			binary, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			receipt, receiptWriter, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer closeCommandTestFile(t, receipt)
			defer closeCommandTestFile(t, receiptWriter)
			child := exec.CommandContext(ctx, binary, "-test.run=^TestSetNativeTerminalConfirmationAndCancellation$")
			child.Env = append(os.Environ(), "ENKV_SET_NATIVE_TERMINAL="+mode, "ENKV_SET_NATIVE_SOURCE="+path)
			child.Stdin = inputSlave
			child.ExtraFiles = []*os.File{receiptWriter}
			child.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
			var out, diagnostic bytes.Buffer
			child.Stdout, child.Stderr = &out, &diagnostic
			expected := []byte("synthetic-terminal-value")
			if mode == "paste" || strings.HasPrefix(mode, "challenge-") {
				expected = []byte("first synthetic line\n\nlast synthetic line\n")
			}
			if mode == "maximum" || mode == "first-over" || mode == "second-over" {
				expected = bytes.Repeat([]byte("M"), 65536)
			}
			if strings.HasPrefix(mode, "base64-") {
				expected = []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0, 255}, 32768)))
			}
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			setNativeJoinOnFailure(t, child)
			if err := master.SetReadDeadline(time.Now().Add(15 * time.Second)); err != nil {
				t.Fatal(err)
			}
			observations := make(chan setTerminalObservation, 1)
			go setNativeEmulator(master, mode, expected, observations)
			waitErr := child.Wait()
			if err := master.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			observation := <-observations
			if waitErr != nil {
				t.Fatal("native terminal command did not join", waitErr, observation.prompts, observation.confirms)
			}
			var restoration struct {
				Restored                        bool
				Code, BeforeFlags, AfterFlags   int
				ModesEqual, ModeRead, FlagsRead bool
			}
			if err := receipt.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := json.NewDecoder(receipt).Decode(&restoration); err != nil || !restoration.Restored {
				t.Fatal("terminal modes or shared flags were not restored before process return", err, restoration)
			}

			if mode == "preflight-refusal" {
				if observation.probes != 0 || observation.prompts != 0 || observation.confirms != 0 || len(observation.bytes) != 0 {
					t.Fatal("invalid source prompted for input")
				}
			} else if observation.probes != 1 || (mode != "unsupported" && mode != "challenge-unframed" && mode != "challenge-cancel") && observation.prompts < 1 || !bytes.Contains(observation.bytes, []byte("\x1b[?2004l")) {
				t.Fatal("terminal capability or cleanup protocol missing", observation.probes, observation.prompts)
			}

			if strings.HasPrefix(mode, "challenge-") {
				expectedChallenges := 1
				if mode == "challenge-wrong-retry" {
					expectedChallenges = 2
				}
				if observation.challenges != expectedChallenges {
					t.Fatal("public framing challenge retry differs", observation.challenges, expectedChallenges)
				}
				failedProof := mode == "challenge-unframed" || mode == "challenge-cancel"
				if failedProof && (observation.prompts != 0 || observation.confirms != 0) {
					t.Fatal("unproved framing accepted secret input")
				}
				if !failedProof && (observation.prompts != 1 || observation.confirms != 1) {
					t.Fatal("public proof changed secret confirmation", observation.prompts, observation.confirms)
				}
			} else if observation.challenges != 0 {
				t.Fatal("explicit terminal reply incorrectly requested challenge")
			}
			for _, body := range [][]byte{out.Bytes(), diagnostic.Bytes(), observation.bytes} {
				for _, private := range [][]byte{expected, []byte("different private confirmation"), []byte("partial-cancelled-secret"), []byte("unexplained synthetic tail"), []byte("early synthetic input")} {
					marker := private[:min(len(private), 32)]
					if bytes.Contains(body, marker) {
						t.Fatal("private input reached an ordinary output")
					}
				}
			}
			if !json.Valid(out.Bytes()) || bytes.Contains(out.Bytes(), []byte("Secret value")) || bytes.Contains(diagnostic.Bytes(), []byte("Secret value")) || bytes.Contains(out.Bytes(), []byte("Paste ENKV, then press Return")) || bytes.Contains(diagnostic.Bytes(), []byte("Paste ENKV, then press Return")) {
				t.Fatal("terminal prompt reached command output")
			}
			current, err := os.ReadFile(path)
			currentGenerated, generatedErr := os.ReadFile(generatedPath)
			if err != nil || generatedErr != nil {
				t.Fatal("source pair missing after terminal return", err, generatedErr)
			}
			cancelled := strings.HasPrefix(mode, "signal-") || strings.HasPrefix(mode, "suspend-") || strings.HasPrefix(mode, "deadline-") || mode == "first-over" || mode == "second-over" || mode == "base64-first-over" || mode == "base64-second-over" || mode == "unsupported" || mode == "challenge-unframed" || mode == "challenge-cancel" || mode == "preflight-refusal"
			if cancelled {
				if !bytes.Equal(current, original) || !bytes.Equal(currentGenerated, originalGenerated) {
					t.Fatal("cancelled terminal collection changed pair")
				}
				// A separate process proves that the edit lock was released while both
				// PTY peers remain open in this process.
				edit := exec.CommandContext(ctx, binary, "-test.run=^TestSetNativePipeCancellationReleasesPair$")
				edit.Env = append(os.Environ(), "ENKV_SET_NATIVE_PIPE=edit", "ENKV_SET_NATIVE_SOURCE="+path)
				edit.Stdin = bytes.NewBufferString("next terminal edit")
				if body, err := edit.CombinedOutput(); err != nil || !json.Valid(body) {
					t.Fatal("next process could not edit after terminal cancellation", err)
				}
				return
			}
			if observation.confirms < 1 || mode == "mismatch" && (observation.prompts != 2 || observation.confirms != 2) {
				t.Fatal("terminal confirmation or retry was not separate", observation.prompts, observation.confirms)
			}
			if strings.HasPrefix(mode, "tail-first") && (observation.prompts != 2 || observation.confirms != 1) {
				t.Fatal("first Enter tail was accepted instead of discarded", observation.prompts, observation.confirms)
			}
			if strings.HasPrefix(mode, "tail-second") && (observation.prompts != 2 || observation.confirms != 2) {
				t.Fatal("confirmation Enter tail was accepted instead of discarded", observation.prompts, observation.confirms)
			}
			if !bytes.Contains(observation.bytes, []byte("***")) {
				t.Fatal("terminal input mask missing")
			}
			setNativeCheckSealed(t, currentGenerated, expected, strings.HasPrefix(mode, "base64-"))
		})
	}
}

func setNativePendingInputEmpty(file *os.File, modes *unix.Termios, flags int) bool {
	raw, err := file.SyscallConn()
	if err != nil {
		return false
	}
	pending := *modes
	pending.Lflag &^= unix.ICANON
	pending.Cc[unix.VMIN], pending.Cc[unix.VTIME] = 0, 0
	if err := setNativeSetTerminalModes(file, &pending); err != nil {
		return false
	}
	var count int
	var readErr, flagsErr, restoreFlagsErr error
	var scratch [256]byte
	controlErr := raw.Control(func(fd uintptr) {
		_, flagsErr = unix.FcntlInt(fd, unix.F_SETFL, flags|unix.O_NONBLOCK)
		if flagsErr == nil {
			count, readErr = unix.Read(int(fd), scratch[:])
		}
		_, restoreFlagsErr = unix.FcntlInt(fd, unix.F_SETFL, flags)
	})
	clear(scratch[:])
	restoreModesErr := setNativeSetTerminalModes(file, modes)
	return controlErr == nil && flagsErr == nil && restoreFlagsErr == nil && restoreModesErr == nil && count <= 0 && (readErr == nil || errors.Is(readErr, unix.EAGAIN))
}

func setNativeCheckSealed(t *testing.T, generated, expected []byte, encoded bool) {
	t.Helper()
	var source struct {
		Secrets map[string]struct{ Sealed []byte }
	}
	if json.Unmarshal(generated, &source) != nil {
		t.Fatal("generated source invalid")
	}
	envelope, err := contract.DecodeSealedInputEnvelope(source.Secrets["terminal-value"].Sealed)
	if err != nil {
		t.Fatal("terminal did not seal an exact input", err)
	}
	fixture, _ := installedarchive.LoadReader(t, "aws")
	packet, err := fixture.Archive.DecryptAuthority(envelope.AuthorityWrap.RSACiphertext)
	if err != nil || len(packet) != 68 {
		t.Fatal("synthetic sealed-key packet invalid", err)
	}
	defer clear(packet)
	block, err := aes.NewCipher(packet[36:])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := contract.EncodeSealedInputAAD(envelope.Core)
	if err != nil {
		t.Fatal(err)
	}
	value, err := gcm.Open(nil, envelope.Nonce[:], envelope.Ciphertext, aad)
	defer clear(value)
	contentLength := len(expected)
	if encoded {
		decoded, decodeErr := base64.StdEncoding.Strict().DecodeString(string(expected))
		if decodeErr != nil {
			t.Fatal(decodeErr)
		}
		contentLength = len(decoded)
		clear(decoded)
	}
	if err != nil || !bytes.Equal(value, expected) || envelope.Core.ContentLength != uint32(contentLength) || envelope.Core.RetainedLength != uint32(len(expected)) {
		t.Fatal("terminal confirmation changed exact synthetic bytes", err)
	}
}

// full_only: false
func TestSetNativeStreamsPreserveExactBytes(t *testing.T) {
	if mode := os.Getenv("ENKV_SET_NATIVE_STREAM"); mode != "" {
		args := []string{"--source", os.Getenv("ENKV_SET_NATIVE_SOURCE"), "--source-format", "json", "--name", "terminal-value", "--json"}
		if mode == "base64" {
			args = append(args, "--base64")
		}
		os.Exit(runSet(args, os.Stdin, os.Stdout, os.Stderr))
	}
	maximum := bytes.Repeat([]byte{0, 255}, 32768)
	encodedMaximum := []byte(base64.StdEncoding.EncodeToString(maximum))
	for _, row := range []struct {
		name           string
		input          []byte
		encoded, valid bool
	}{
		{"empty", nil, false, true},
		{"binary", []byte{0, 255, 0, 10}, false, true},
		{"final-newline", []byte("one synthetic line\n\nlast line\n"), false, true},
		{"raw-maximum", maximum, false, true},
		{"base64-maximum", encodedMaximum, true, true},
		{"raw-one-over", append(bytes.Clone(maximum), 0), false, false},
		{"base64-one-over", []byte(base64.StdEncoding.EncodeToString(append(bytes.Clone(maximum), 0))), true, false},
		{"invalid-base64", []byte("AB=="), true, false},
	} {
		kinds := []string{"pipe", "file"}
		if row.name == "empty" {
			kinds = append(kinds, "null-device")
		}
		for _, kind := range kinds {
			t.Run(row.name+"/"+kind, func(t *testing.T) {
				path, _, _, _ := setCommandPreparedSource(t)
				original, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var source struct{ Generated string }
				if json.Unmarshal(original, &source) != nil {
					t.Fatal("invalid stream source")
				}
				generatedPath := filepath.Join(filepath.Dir(path), source.Generated)
				originalGenerated, err := os.ReadFile(generatedPath)
				if err != nil {
					t.Fatal(err)
				}
				binary, err := os.Executable()
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				child := exec.CommandContext(ctx, binary, "-test.run=^TestSetNativeStreamsPreserveExactBytes$")
				mode := "raw"
				if row.encoded {
					mode = "base64"
				}
				child.Env = append(os.Environ(), "ENKV_SET_NATIVE_STREAM="+mode, "ENKV_SET_NATIVE_SOURCE="+path)
				child.Stdin = bytes.NewReader(row.input)
				if kind == "null-device" {
					file, err := os.Open(os.DevNull)
					if err != nil {
						t.Fatal(err)
					}
					defer closeCommandTestFile(t, file)
					child.Stdin = file
				}
				if kind == "file" {
					inputPath := filepath.Join(t.TempDir(), "input")
					if err := os.WriteFile(inputPath, row.input, 0600); err != nil {
						t.Fatal(err)
					}
					file, err := os.Open(inputPath)
					if err != nil {
						t.Fatal(err)
					}
					defer closeCommandTestFile(t, file)
					child.Stdin = file
				}
				var out, diagnostic bytes.Buffer
				child.Stdout, child.Stderr = &out, &diagnostic
				runErr := child.Run()
				if row.valid && runErr != nil {
					var facts struct {
						State   string `json:"state_result"`
						Summary string `json:"summary"`
					}
					_ = json.Unmarshal(out.Bytes(), &facts)
					t.Fatal("native stream refused exact bytes", runErr, facts, diagnostic.String())
				}
				if !row.valid {
					var exit *exec.ExitError
					if !errors.As(runErr, &exit) || exit.ExitCode() != 2 {
						t.Fatal("invalid native stream did not refuse", runErr)
					}
				}
				if !json.Valid(out.Bytes()) || bytes.Contains(out.Bytes(), []byte("Secret value")) || bytes.Contains(diagnostic.Bytes(), []byte("Secret value")) || bytes.Contains(out.Bytes(), []byte("\x1b[")) || bytes.Contains(diagnostic.Bytes(), []byte("\x1b[")) {
					t.Fatal("native stream returned a terminal interaction")
				}
				if len(row.input) >= 4 {
					marker := row.input[:min(len(row.input), 32)]
					if bytes.Contains(out.Bytes(), marker) || bytes.Contains(diagnostic.Bytes(), marker) {
						t.Fatal("native stream input reached an ordinary output")
					}
				}
				current, err := os.ReadFile(path)
				generated, generatedErr := os.ReadFile(generatedPath)
				if err != nil || generatedErr != nil {
					t.Fatal("native stream lost source pair", err, generatedErr)
				}
				if row.valid {
					setNativeCheckSealed(t, generated, row.input, row.encoded)
				} else if !bytes.Equal(current, original) || !bytes.Equal(generated, originalGenerated) {
					t.Fatal("refused native stream changed source pair")
				}
			})
		}
	}
}
