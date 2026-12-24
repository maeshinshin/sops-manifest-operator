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

func pgpUnwrapper(armoredKey, passphrase []byte) (unwrapFunc, error) {
	ring, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(armoredKey))
	if err != nil || len(ring) == 0 || ring[0].PrivateKey == nil {
		return nil, &Error{Kind: KindKey, Message: "the PGP private key cannot be read"}
	}
	entity := ring[0]
	if err := entity.DecryptPrivateKeys(passphrase); err != nil {
		return nil, &Error{Kind: KindKey, Message: "the passphrase does not unlock the PGP private key"}
	}
	// sops records whatever fingerprint it was given, which can be a subkey's.
	ours := map[string]bool{fmt.Sprintf("%X", entity.PrimaryKey.Fingerprint): true}
	for _, sub := range entity.Subkeys {
		ours[fmt.Sprintf("%X", sub.PublicKey.Fingerprint)] = true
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
		message, err := openpgp.ReadMessage(block.Body, openpgp.EntityList{entity}, nil, nil)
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
