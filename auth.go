package main

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
)

const socksPassword = 2

type credentials struct {
	user, password string
}

func (c *credentials) set(value string) error {
	user, password, ok := strings.Cut(value, ":")
	if !ok || len(user) == 0 || len(user) > 255 || len(password) == 0 || len(password) > 255 {
		return errors.New("expected user:password with 1 to 255 bytes per field")
	}
	*c = credentials{user, password}
	return nil
}

func (c credentials) matches(user, password string) bool {
	return subtle.ConstantTimeCompare([]byte(user), []byte(c.user))&
		subtle.ConstantTimeCompare([]byte(password), []byte(c.password)) == 1
}

func (c credentials) acceptsHTTP(r *http.Request) bool {
	scheme, encoded, ok := strings.Cut(r.Header.Get("Proxy-Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return false
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	user, password, ok := strings.Cut(string(data), ":")
	return err == nil && ok && c.matches(user, password)
}

func readField(r io.Reader) (string, error) {
	var buf [255]byte
	if _, err := io.ReadFull(r, buf[:1]); err != nil {
		return "", err
	}
	field := buf[:buf[0]]
	_, err := io.ReadFull(r, field)
	return string(field), err
}

func (c credentials) authenticateSOCKS(conn net.Conn) bool {
	var version [1]byte
	if _, err := io.ReadFull(conn, version[:]); err != nil || version[0] != 1 {
		return false
	}
	user, err := readField(conn)
	if err != nil {
		return false
	}
	password, err := readField(conn)
	if err != nil || !c.matches(user, password) {
		conn.Write([]byte{1, 1})
		return false
	}
	_, err = conn.Write([]byte{1, 0})
	return err == nil
}
