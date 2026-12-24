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

	"filippo.io/age"
	sopsage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/keys"
)

func ageUnwrapper(identities []byte) (unwrapFunc, error) {
	// age's own parser knows only native identities. The one in sops also builds
	// plugin identities, which run external programs.
	ids, err := age.ParseIdentities(bytes.NewReader(identities))
	if err != nil {
		return nil, &Error{Kind: KindKey, Message: "the age identities cannot be read; plugin and SSH keys are not supported"}
	}
	return func(k keys.MasterKey) []byte {
		master, ok := k.(*sopsage.MasterKey)
		if !ok {
			return nil
		}
		// ids is never empty here. A MasterKey without identities would look for
		// them in the environment and the home directory.
		sopsage.ParsedIdentities(ids).ApplyToMasterKey(master)
		dataKey, err := master.Decrypt()
		if err != nil {
			return nil
		}
		return dataKey
	}, nil
}
