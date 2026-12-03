//go:build !darwin

package main

import "errors"

var errNoKeychain = errors.New("the keychain is macOS only; use " + passphraseFileEnv)

func keychainRead(string) ([]byte, error) { return nil, errNoKeychain }
func keychainStore(string, []byte) error  { return errNoKeychain }
func keychainDelete(string) error         { return errNoKeychain }
