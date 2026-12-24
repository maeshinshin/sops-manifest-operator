/*
Copyright 2026 maeshinshin.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package decryption

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"fmt"
	"io"
	"slices"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/pgp"
)

func newPGP(t *testing.T) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity("test", "", "test@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func armored(t *testing.T, blockType string, write func(io.Writer) error) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, blockType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := write(w); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func privateKey(t *testing.T, e *openpgp.Entity) []byte {
	t.Helper()
	return armored(t, openpgp.PrivateKeyType, func(w io.Writer) error {
		return e.SerializePrivateWithoutSigning(w, nil)
	})
}

// encryptTo is the armored PGP message sops stores for a data key.
func encryptTo(t *testing.T, e *openpgp.Entity, plaintext []byte, cfg *packet.Config) string {
	t.Helper()
	return string(armored(t, "PGP MESSAGE", func(w io.Writer) error {
		pt, err := openpgp.Encrypt(w, []*openpgp.Entity{e}, nil, &openpgp.FileHints{IsBinary: true}, cfg)
		if err != nil {
			return err
		}
		if _, err := pt.Write(plaintext); err != nil {
			return err
		}
		return pt.Close()
	}))
}

// sealPGP encrypts for e, recording fingerprint in the file.
func sealPGP(t *testing.T, e *openpgp.Entity, fingerprint string) encrypted {
	t.Helper()
	dataKey := make([]byte, 32)
	_, _ = rand.Read(dataKey)
	master := &pgp.MasterKey{Fingerprint: fingerprint, EncryptedKey: encryptTo(t, e, dataKey, nil)}
	return sealWith(t, plain, dataKey, sops.KeyGroup{master})
}

func TestPGP(t *testing.T) {
	key := newPGP(t)
	primary := fmt.Sprintf("%X", key.PrimaryKey.Fingerprint)
	subkey := fmt.Sprintf("%X", key.Subkeys[0].PublicKey.Fingerprint)
	unprotected := privateKey(t, key)
	public := armored(t, openpgp.PublicKeyType, key.Serialize)
	e := sealPGP(t, key, primary)
	bySubkey := sealPGP(t, key, subkey)
	bySubkeyExact := sealPGP(t, key, subkey+"!")
	otherKey := newPGP(t)

	locked := newPGP(t)
	lockedFile := sealPGP(t, locked, fmt.Sprintf("%X", locked.PrimaryKey.Fingerprint))
	if err := locked.EncryptPrivateKeys([]byte("open sesame"), nil); err != nil {
		t.Fatal(err)
	}
	protected := privateKey(t, locked)

	tests := []struct {
		name string
		in   encrypted
		keys Keys
		kind Kind // empty: decrypts
	}{
		{"PGP key", e, Keys{PGP: unprotected}, ""},
		{"PGP fingerprint of the encryption subkey", bySubkey, Keys{PGP: unprotected}, ""},
		{"PGP fingerprint of the encryption subkey with !", bySubkeyExact, Keys{PGP: unprotected}, ""},
		{"PGP key with passphrase", lockedFile, Keys{PGP: protected, Passphrase: []byte("open sesame")}, ""},
		{"PGP wrong passphrase", lockedFile, Keys{PGP: protected, Passphrase: []byte("guess")}, KindKey},
		{"PGP missing passphrase", lockedFile, Keys{PGP: protected}, KindKey},
		{"PGP public key only", e, Keys{PGP: public}, KindKey},
		{"PGP malformed key", e, Keys{PGP: []byte("not a key")}, KindKey},
		{"PGP fingerprint not in the file", e, Keys{PGP: privateKey(t, otherKey)}, KindDecrypt},
		{"age key for a PGP file", e, Keys{Age: []byte(newAge(t).String())}, KindDecrypt},
		{"age and PGP keys, file is PGP", e, Keys{Age: []byte(newAge(t).String()), PGP: unprotected}, ""},
		{"no key at all", e, Keys{}, KindKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decrypt(tt.in, tt.keys)
			if tt.kind == "" {
				assertPlain(t, got, err, plain)
				return
			}
			_ = assertKind(t, got, err, tt.kind)
		})
	}
}

func TestPGPKeyRing(t *testing.T) {
	first, second := newPGP(t), newPGP(t)
	forFirst := sealPGP(t, first, fmt.Sprintf("%X", first.PrimaryKey.Fingerprint))
	forSecond := sealPGP(t, second, fmt.Sprintf("%X", second.PrimaryKey.Fingerprint))
	forSecondSubkey := sealPGP(t, second, fmt.Sprintf("%X", second.Subkeys[0].PublicKey.Fingerprint))
	firstKey, secondKey := privateKey(t, first), privateKey(t, second)
	oneBlock := armored(t, openpgp.PrivateKeyType, func(w io.Writer) error {
		if err := first.SerializePrivateWithoutSigning(w, nil); err != nil {
			return err
		}
		return second.SerializePrivateWithoutSigning(w, nil)
	})
	twoBlocks := slices.Concat(firstKey, []byte("\n"), secondKey)
	public := armored(t, openpgp.PublicKeyType, first.Serialize)

	locked := newPGP(t)
	forLocked := sealPGP(t, locked, fmt.Sprintf("%X", locked.PrimaryKey.Fingerprint))
	if err := locked.EncryptPrivateKeys([]byte("open sesame"), nil); err != nil {
		t.Fatal(err)
	}
	lockedFirst := slices.Concat(privateKey(t, locked), []byte("\n"), secondKey)

	const (
		unreadable = "the PGP private key cannot be read"
		needed     = "the PGP private key needs a passphrase: set passphraseRef"
		wrong      = "the passphrase does not unlock the PGP private key"
	)
	tests := []struct {
		name       string
		in         encrypted
		key        []byte
		passphrase string
		want       string // empty: decrypts
	}{
		{"two keys in one block, first", forFirst, oneBlock, "", ""},
		{"two keys in one block, second", forSecond, oneBlock, "", ""},
		{"two blocks, first", forFirst, twoBlocks, "", ""},
		{"two blocks, second", forSecond, twoBlocks, "", ""},
		{"two blocks without a newline between", forSecond, slices.Concat(bytes.TrimSpace(firstKey), secondKey), "", ""},
		{"subkey of the second key", forSecondSubkey, twoBlocks, "", ""},
		{"public key before the private key", forSecond, slices.Concat(public, []byte("\n"), secondKey), "", ""},
		{"first key locked, file for the second", forSecond, lockedFirst, "open sesame", ""},
		{"first key locked, file for the first", forLocked, lockedFirst, "open sesame", ""},
		{"no passphrase", forSecond, lockedFirst, "", needed},
		{"wrong passphrase", forSecond, lockedFirst, "guess", wrong},
		{"second key locked, no passphrase", forSecond, slices.Concat(secondKey, []byte("\n"), privateKey(t, locked)), "", needed},
		{"public keys only", forFirst, slices.Concat(public, []byte("\n"), public), "", unreadable},
		{"text after a block", forFirst, slices.Concat(firstKey, []byte("\nmore")), "", unreadable},
		{"truncated second block", forFirst, slices.Concat(firstKey, []byte("\n"), secondKey[:len(secondKey)/2]), "", unreadable},
		{"damaged second block before a good one", forFirst, slices.Concat(firstKey,
			[]byte("\n-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nAAAA\n-----END PGP PRIVATE KEY BLOCK-----\n"), secondKey), "", unreadable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decrypt(tt.in, Keys{PGP: tt.key, Passphrase: []byte(tt.passphrase)})
			if tt.want == "" {
				assertPlain(t, got, err, plain)
				return
			}
			if e := assertKind(t, got, err, KindKey); e.Message != tt.want {
				t.Errorf("message %q, want %q", e.Message, tt.want)
			}
		})
	}
}

// A writer of the file can encrypt to the public key, so the data key must not be read without a limit.
func TestPGPOversizedDataKeyIsRefused(t *testing.T) {
	key := newPGP(t)
	master := &pgp.MasterKey{
		Fingerprint: fmt.Sprintf("%X", key.PrimaryKey.Fingerprint),
		EncryptedKey: encryptTo(t, key, make([]byte, 64<<20), &packet.Config{
			DefaultCompressionAlgo: packet.CompressionZIP,
			CompressionConfig:      &packet.CompressionConfig{Level: flate.BestCompression},
		}),
	}
	unwrap, err := pgpUnwrapper(privateKey(t, key), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := unwrap(master); got != nil {
		t.Fatalf("got a data key of %d bytes", len(got))
	}
}
