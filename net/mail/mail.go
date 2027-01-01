// Package mail provides a hardened replacement for net/mail rejecting CR/LF
// and NUL header injection in email addresses and enforcing size caps on
// ReadMessage.
package mail

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	stdmail "net/mail"
	"strings"
)

// DefaultMaxMessageBytes caps the total message size read by ReadMessage (10 MiB).
const DefaultMaxMessageBytes int64 = 10 << 20

var (
	ErrMessageTooLarge = errors.New("garden/net/mail: message exceeds maximum size")
	ErrHeaderNotPresent = stdmail.ErrHeaderNotPresent
)

type (
	Address       = stdmail.Address
	AddressParser = stdmail.AddressParser
	Header        = stdmail.Header
	Message       = stdmail.Message
)

var ParseDate = stdmail.ParseDate

func hasCRLFOrNul(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

// ParseAddress parses a single RFC 5322 address after rejecting CR, LF, and NUL bytes.
func ParseAddress(address string) (*Address, error) {
	if hasCRLFOrNul(address) {
		return nil, errors.New("garden/net/mail: CR/LF/NUL forbidden in address")
	}
	a, err := stdmail.ParseAddress(address)
	if err != nil {
		return nil, err
	}
	if hasCRLFOrNul(a.Name) || hasCRLFOrNul(a.Address) {
		return nil, errors.New("garden/net/mail: parsed address contains CR/LF/NUL")
	}
	return a, nil
}

// ParseAddressList parses a list of RFC 5322 addresses after rejecting CR, LF, and NUL bytes.
func ParseAddressList(list string) ([]*Address, error) {
	if hasCRLFOrNul(list) {
		return nil, errors.New("garden/net/mail: CR/LF/NUL forbidden in address list")
	}
	addrs, err := stdmail.ParseAddressList(list)
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if hasCRLFOrNul(a.Name) || hasCRLFOrNul(a.Address) {
			return nil, errors.New("garden/net/mail: parsed address contains CR/LF/NUL")
		}
	}
	return addrs, nil
}

// ReadMessage reads a mail message capped at DefaultMaxMessageBytes.
func ReadMessage(r io.Reader) (*Message, error) {
	return ReadMessageWithLimit(r, DefaultMaxMessageBytes)
}

// ReadMessageWithLimit reads a mail message capped at maxBytes.
func ReadMessageWithLimit(r io.Reader, maxBytes int64) (*Message, error) {
	if maxBytes <= 0 {
		return nil, errors.New("garden/net/mail: maxBytes must be positive")
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: exceeds %d bytes", ErrMessageTooLarge, maxBytes)
	}
	return stdmail.ReadMessage(bytes.NewReader(data))
}
