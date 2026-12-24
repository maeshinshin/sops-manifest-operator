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
	"fmt"
	"io"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/getsops/sops/v3/keys"
	sopspgp "github.com/getsops/sops/v3/pgp"
)

// dataKeySize is the length of every sops data key.
const dataKeySize = 32

// privateKeys returns every private key in the armored blocks of data.
// ReadArmoredKeyRing reads one block and skips what it does not know, so it is given one at a time.
func privateKeys(data []byte) (openpgp.EntityList, bool) {
	var ring openpgp.EntityList
	for rest := data; ; {
		_, tail, found := bytes.Cut(rest, []byte("-----END PGP "))
		if !found {
			return nil, false
		}
		_, tail, found = bytes.Cut(tail, []byte("-----"))
		if !found {
			return nil, false
		}
		entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(rest[:len(rest)-len(tail)]))
		if err != nil {
			return nil, false
		}
		for _, e := range entities {
			if e.PrivateKey != nil {
				ring = append(ring, e)
			}
		}
		if rest = bytes.TrimSpace(tail); len(rest) == 0 {
			return ring, len(ring) > 0
		}
		if !bytes.HasPrefix(rest, []byte("-----BEGIN PGP ")) {
			return nil, false
		}
	}
}

func pgpUnwrapper(armoredKeys, passphrase []byte) (unwrapFunc, error) {
	ring, ok := privateKeys(armoredKeys)
	if !ok {
		return nil, &Error{Kind: KindKey, Message: "the PGP private key cannot be read"}
	}
	// sops records whatever fingerprint it was given, which can be a subkey's.
	ours := map[string]bool{}
	for _, entity := range ring {
		if err := entity.DecryptPrivateKeys(passphrase); err != nil {
			message := "the passphrase does not unlock the PGP private key"
			if len(passphrase) == 0 {
				message = "the PGP private key needs a passphrase: set passphraseRef"
			}
			return nil, &Error{Kind: KindKey, Message: message}
		}
		ours[fmt.Sprintf("%X", entity.PrimaryKey.Fingerprint)] = true
		for _, sub := range entity.Subkeys {
			ours[fmt.Sprintf("%X", sub.PublicKey.Fingerprint)] = true
		}
	}

	// sops' own MasterKey.Decrypt reads keyrings from disk and runs gpg.
	return func(k keys.MasterKey) []byte {
		master, ok := k.(*sopspgp.MasterKey)
		if !ok || !ours[strings.ToUpper(strings.TrimSuffix(strings.ReplaceAll(master.Fingerprint, " ", ""), "!"))] {
			return nil
		}
		block, err := armor.Decode(strings.NewReader(master.EncryptedKey))
		if err != nil {
			return nil
		}
		message, err := openpgp.ReadMessage(block.Body, ring, nil, nil)
		if err != nil {
			return nil
		}
		// Bounded: a small compressed message can expand without limit.
		dataKey, err := io.ReadAll(io.LimitReader(message.UnverifiedBody, dataKeySize+1))
		if err != nil || len(dataKey) != dataKeySize {
			return nil
		}
		return dataKey
	}, nil
}
