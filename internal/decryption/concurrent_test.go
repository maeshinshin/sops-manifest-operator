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
	"fmt"
	"strings"
	"sync"
	"testing"

	"filippo.io/age"
)

func TestConcurrentDecryptWithDifferentKeys(t *testing.T) {
	type job struct {
		in   encrypted
		keys Keys
		want string
	}
	var jobs []job
	add := func(i int, seal func(manifest string) (encrypted, Keys)) {
		manifest := strings.ReplaceAll(plain, "one.example.com", fmt.Sprintf("n%d.example.com", i))
		e, k := seal(manifest)
		jobs = append(jobs, job{e, k, manifest})
	}
	for i := range 3 {
		id := newAge(t)
		add(i, func(m string) (encrypted, Keys) {
			return seal(t, m, ageGroup(t, id.Recipient().String())), Keys{Age: []byte(id.String())}
		})
	}
	pq, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	add(3, func(m string) (encrypted, Keys) {
		return seal(t, m, ageGroup(t, pq.Recipient().String())), Keys{Age: []byte(pq.String())}
	})
	key := newPGP(t)
	pgpFile := sealPGP(t, key, fmt.Sprintf("%X", key.PrimaryKey.Fingerprint))
	jobs = append(jobs, job{pgpFile, Keys{PGP: privateKey(t, key)}, plain})

	var wg sync.WaitGroup
	for _, j := range jobs {
		for range 4 {
			wg.Go(func() {
				for range 5 {
					got, err := decrypt(j.in, j.keys)
					if err != nil || !jsonEqual(got, j.want) {
						t.Errorf("got %q, %v", got, err)
						return
					}
				}
			})
		}
	}
	wg.Wait()
}
