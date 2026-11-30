package crypto

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"time"
	"unicode/utf8"

	"enkv.sh/core/contract"
)

const (
	configurationTerminalProbe   = "\x1b[?2004h\x1b[?2004$p"
	configurationTerminalCursor  = "\x1b[6n"
	configurationTerminalFirst   = "Secret value: "
	configurationTerminalConfirm = "Confirm secret value: "
	// Two full retained entries, each with a one-over sentinel, plus the
	// read window and bounded delimiter/cursor storage remain in Crypto.
	configurationTerminalMaximumPrivateBytes = 2*(contract.CryptoMaxRetainedValue+1) + 256 + 64
)

type configurationTerminalReader struct {
	terminal       ConfigurationInputTerminal
	window         [256]byte
	at, end, empty int
	pending        error
}

func (r *configurationTerminalReader) next(ctx context.Context) (byte, error) {
	for r.at == r.end {
		clear(r.window[:])
		r.at, r.end = 0, 0
		if r.pending != nil {
			return 0, r.pending
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		n, err := r.terminal.ReadContext(ctx, r.window[:])
		if n < 0 || n > len(r.window) {
			return 0, io.ErrNoProgress
		}
		r.end, r.pending = n, err
		if n == 0 {
			r.empty++
			if r.empty >= 100 {
				return 0, io.ErrNoProgress
			}
		} else {
			r.empty = 0
		}
	}
	b := r.window[r.at]
	r.window[r.at] = 0
	r.at++
	return b, nil
}
func (r *configurationTerminalReader) discard() error {
	clear(r.window[:])
	r.at, r.end = 0, 0
	r.pending = nil
	return r.terminal.FlushInput()
}
func (r *configurationTerminalReader) write(ctx context.Context, s string) error {
	return r.terminal.WritePublic(ctx, []byte(s))
}
func configurationTerminalCode(ctx context.Context, err error) contract.CryptoResultCode {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return contract.CryptoExpired
	}
	if ctx.Err() != nil {
		return contract.CryptoCancelled
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return contract.CryptoInvalidInput
	}
	return contract.CryptoCustodyUnavailable
}

// establishFraming requires a mode report or an observed public paste.
func (r *configurationTerminalReader) establishFraming(ctx context.Context) bool {
	if r.write(ctx, configurationTerminalProbe) != nil {
		return false
	}
	probe, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	for _, want := range []byte("\x1b[?2004;") {
		b, err := r.next(probe)
		if err != nil {
			return ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) && r.checkPublicPaste(ctx)
		}
		if b != want {
			// Unsolicited input cannot qualify the terminal. Start a fresh,
			// explicit public check after discarding the probe's pending input.
			return r.checkPublicPaste(ctx)
		}
	}
	for _, want := range []byte("1$y") {
		b, err := r.next(probe)
		if err != nil || b != want {
			return false
		}
	}
	return r.at == r.end
}

func (r *configurationTerminalReader) checkPublicPaste(ctx context.Context) bool {
	const phrase = "ENKV"
	for {
		if r.discard() != nil || r.write(ctx, "Paste ENKV, then press Return: ") != nil {
			return false
		}
		b, err := r.next(ctx)
		for err == nil && (b == '\r' || b == '\n') {
			b, err = r.next(ctx)
		}
		if err != nil || b != 27 {
			return false
		}
		for _, want := range []byte("[200~") {
			b, err = r.next(ctx)
			if err != nil || b != want {
				return false
			}
		}
		size, match := 0, true
		err = r.readPaste(ctx, func(b byte) error {
			if size == contract.CryptoMaxRetainedValue {
				return contract.ErrRecordCapacity
			}
			if size >= len(phrase) || b != phrase[size] {
				match = false
			}
			size++
			return nil
		})
		if err != nil {
			return false
		}
		b, err = r.next(ctx)
		if err != nil || (b != '\r' && b != '\n') {
			return false
		}
		clean, err := r.barrier(ctx)
		if err != nil {
			return false
		}
		if match && size == len(phrase) && clean {
			return r.write(ctx, "\r\n") == nil
		}
		if r.write(ctx, "\r\nThe public paste did not match. Try again.\r\n") != nil {
			return false
		}
	}
}

// barrier orders a separate Enter before a later prompt or seal. Any bytes
// ahead of the terminal's cursor reply invalidate the complete attempt.
func (r *configurationTerminalReader) barrier(ctx context.Context) (bool, error) {
	if err := r.write(ctx, configurationTerminalCursor); err != nil {
		return false, err
	}
	wait, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	dirty := false
	state, digits := 0, 0
	for n := 0; n < 2*contract.CryptoMaxRetainedValue+64; n++ {
		b, err := r.next(wait)
		if err != nil {
			return false, err
		}
		switch state {
		case 0:
			if b == 27 {
				state = 1
			} else {
				dirty = true
			}
		case 1:
			if b == '[' {
				state = 2
				digits = 0
			} else {
				dirty = true
				state = 0
			}
		case 2:
			if b >= '0' && b <= '9' && digits < 6 {
				digits++
			} else if b == ';' && digits > 0 {
				state = 3
				digits = 0
			} else {
				dirty = true
				state = 0
			}
		case 3:
			if b >= '0' && b <= '9' && digits < 6 {
				digits++
			} else if b == 'R' && digits > 0 {
				return !dirty && r.at == r.end, nil
			} else {
				dirty = true
				state = 0
			}
		}
	}
	return false, io.ErrNoProgress
}

// readPaste emits only payload bytes. The end marker can span input reads or
// share a prefix with the payload.
func (r *configurationTerminalReader) readPaste(ctx context.Context, emit func(byte) error) error {
	var pending [6]byte
	defer clear(pending[:])
	end := []byte("\x1b[201~")
	n := 0
	for {
		b, err := r.next(ctx)
		if err != nil {
			return err
		}
		pending[n] = b
		n++
		for n > 0 && !bytes.HasPrefix(end, pending[:n]) {
			if err := emit(pending[0]); err != nil {
				return err
			}
			copy(pending[:], pending[1:n])
			n--
			pending[n] = 0
		}
		if n == len(end) {
			return nil
		}
	}
}

func (r *configurationTerminalReader) entry(ctx context.Context, buffer []byte) (int, bool, error) {
	n, masked := 0, false
	appendByte := func(b byte) error {
		if n == len(buffer)-1 {
			return contract.ErrRecordCapacity
		}
		buffer[n] = b
		n++
		if !masked {
			masked = true
			return r.write(ctx, "***")
		}
		return nil
	}
	for {
		b, err := r.next(ctx)
		if err != nil {
			return n, false, err
		}
		if b == 27 {
			var sequence [5]byte
			for i := range sequence {
				sequence[i], err = r.next(ctx)
				if err != nil {
					clear(sequence[:])
					return n, false, err
				}
			}
			start := bytes.Equal(sequence[:], []byte("[200~"))
			clear(sequence[:])
			if !start {
				return n, false, io.ErrUnexpectedEOF
			}
			if err := r.readPaste(ctx, appendByte); err != nil {
				return n, false, err
			}
			continue
		}
		switch b {
		case '\r', '\n':
			if err := r.write(ctx, "\r\n"); err != nil {
				return n, false, err
			}
			clean, err := r.barrier(ctx)
			return n, clean, err
		case 3, 4, 26:
			return n, false, io.ErrUnexpectedEOF
		case 8, 127:
			if n > 0 {
				_, size := utf8.DecodeLastRune(buffer[:n])
				clear(buffer[n-size : n])
				n -= size
				if n == 0 {
					masked = false
					if err := r.write(ctx, "\b\b\b   \b\b\b"); err != nil {
						return n, false, err
					}
				}
			}
		default:
			if b < 32 {
				return n, false, io.ErrUnexpectedEOF
			}
			if err := appendByte(b); err != nil {
				return n, false, err
			}
		}
	}
}

func readConfigurationTerminalValue(ctx context.Context, terminal ConfigurationInputTerminal, options ConfigurationInputOptions) (value []byte, code contract.CryptoResultCode) {
	if err := terminal.Begin(ctx); err != nil {
		return nil, configurationTerminalCode(ctx, err)
	}
	reader := configurationTerminalReader{terminal: terminal}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		writeErr := reader.write(cleanup, "\x1b[?2004l")
		flushErr := reader.discard()
		if (writeErr != nil || flushErr != nil) && code == contract.CryptoSuccess {
			clear(value[:cap(value)])
			value = nil
			code = contract.CryptoCustodyUnavailable
		}
	}()
	if !reader.establishFraming(ctx) {
		if err := reader.write(ctx, "Terminal paste framing is unavailable. Use a file or pipe.\r\n"); err != nil {
			return nil, configurationTerminalCode(ctx, err)
		}
		return nil, contract.CryptoCustodyUnavailable
	}
	if err := reader.discard(); err != nil {
		return nil, configurationTerminalCode(ctx, err)
	}
	limit := int(options.MaximumRawLength)
	if options.Base64 {
		limit = (limit + 2) / 3 * 4
	}
	first, second := make([]byte, limit+1), make([]byte, limit+1)
	defer func() {
		clear(second[:cap(second)])
		if code != contract.CryptoSuccess {
			clear(first[:cap(first)])
		}
	}()
	for {
		clear(first)
		clear(second)
		for index, buffer := range [][]byte{first, second} {
			prompt := configurationTerminalFirst
			if index == 1 {
				prompt = configurationTerminalConfirm
			}
			if err := reader.write(ctx, prompt); err != nil {
				return nil, configurationTerminalCode(ctx, err)
			}
			length, clean, err := reader.entry(ctx, buffer)
			if err != nil {
				if errors.Is(err, contract.ErrRecordCapacity) {
					return nil, contract.CryptoCapacityExceeded
				}
				return nil, configurationTerminalCode(ctx, err)
			}
			if !clean {
				if err := reader.discard(); err != nil {
					return nil, configurationTerminalCode(ctx, err)
				}
				if err := reader.write(ctx, "Input after Enter was discarded. Start again.\r\n"); err != nil {
					return nil, configurationTerminalCode(ctx, err)
				}
				break
			}
			if index == 0 {
				first = first[:length]
				continue
			}
			second = second[:length]
			if len(first) == len(second) && subtle.ConstantTimeCompare(first, second) == 1 {
				if options.Base64 {
					content, err := contract.InputContentLength(contract.InputEncodingBase64, first)
					if err != nil || content > options.MaximumRawLength {
						if content > options.MaximumRawLength || errors.Is(err, contract.ErrRecordCapacity) {
							return nil, contract.CryptoCapacityExceeded
						}
						return nil, contract.CryptoInvalidInput
					}
				}
				return first, contract.CryptoSuccess
			}
			if err := reader.write(ctx, "Values do not match. Start again.\r\n"); err != nil {
				return nil, configurationTerminalCode(ctx, err)
			}
		}
		first, second = first[:cap(first)], second[:cap(second)]
	}
}
