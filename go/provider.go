// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package post

import "sync"

// KeyProvider supplies keys by key ID (spec section 9). Every method returns
// ErrKeyNotHeld (or any other error, or a nil key) when it does not hold the
// key.
//
// Readers call RecipientPrivateKey, PreSharedKey and SignerPublicKey with key
// IDs taken from a header before its MAC is verified: up to 64 recipient
// lookups and one signer lookup per object, all chosen by whoever wrote the
// object. Implementations must treat key IDs as untrusted input, should answer
// from local or cached state, and should rate-limit remote lookups. A reader
// treats every error and every panic from a provider as "not held".
type KeyProvider interface {
	// RecipientPublicKey returns a recipient's public key (writers).
	RecipientPublicKey(id KeyID) (*RecipientPublicKey, error)
	// RecipientPrivateKey returns a recipient's private key (readers).
	RecipientPrivateKey(id KeyID) (*RecipientPrivateKey, error)
	// PreSharedKey returns the PSK of a PSK-suite recipient (writers and readers).
	PreSharedKey(id KeyID) (*PreSharedKey, error)
	// SignerPrivateKey returns a signing key (signing writers).
	SignerPrivateKey(id KeyID) (*SignerPrivateKey, error)
	// SignerPublicKey returns a verification key (readers).
	SignerPublicKey(id KeyID) (*SignerPublicKey, error)
}

// LocalKeyProvider is an in-memory KeyProvider. A private key also provides
// its public key. It is safe for concurrent use.
type LocalKeyProvider struct {
	mu               sync.RWMutex
	recipientPublic  map[KeyID]*RecipientPublicKey
	recipientPrivate map[KeyID]*RecipientPrivateKey
	psks             map[KeyID]*PreSharedKey
	signerPublic     map[KeyID]*SignerPublicKey
	signerPrivate    map[KeyID]*SignerPrivateKey
}

// NewLocalKeyProvider returns an empty in-memory key provider.
func NewLocalKeyProvider() *LocalKeyProvider {
	return &LocalKeyProvider{
		recipientPublic:  map[KeyID]*RecipientPublicKey{},
		recipientPrivate: map[KeyID]*RecipientPrivateKey{},
		psks:             map[KeyID]*PreSharedKey{},
		signerPublic:     map[KeyID]*SignerPublicKey{},
		signerPrivate:    map[KeyID]*SignerPrivateKey{},
	}
}

// AddRecipientPublicKey adds a recipient public key.
func (p *LocalKeyProvider) AddRecipientPublicKey(k *RecipientPublicKey) *LocalKeyProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.recipientPublic[k.KeyID()] = k
	return p
}

// AddRecipientPrivateKey adds a recipient private key and its public key.
func (p *LocalKeyProvider) AddRecipientPrivateKey(k *RecipientPrivateKey) *LocalKeyProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.recipientPrivate[k.KeyID()] = k
	p.recipientPublic[k.KeyID()] = k.PublicKey()
	return p
}

// AddPreSharedKey adds the PSK for a PSK-suite recipient's key ID.
func (p *LocalKeyProvider) AddPreSharedKey(id KeyID, psk *PreSharedKey) *LocalKeyProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.psks[id] = psk
	return p
}

// AddSignerPublicKey adds a verification key.
func (p *LocalKeyProvider) AddSignerPublicKey(k *SignerPublicKey) *LocalKeyProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.signerPublic[k.KeyID()] = k
	return p
}

// AddSignerPrivateKey adds a signing key and its verification key.
func (p *LocalKeyProvider) AddSignerPrivateKey(k *SignerPrivateKey) *LocalKeyProvider {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.signerPrivate[k.KeyID()] = k
	p.signerPublic[k.KeyID()] = k.PublicKey()
	return p
}

func lookup[T any](p *LocalKeyProvider, m map[KeyID]*T, id KeyID) (*T, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if k, ok := m[id]; ok {
		return k, nil
	}
	return nil, ErrKeyNotHeld
}

// RecipientPublicKey implements KeyProvider.
func (p *LocalKeyProvider) RecipientPublicKey(id KeyID) (*RecipientPublicKey, error) {
	return lookup(p, p.recipientPublic, id)
}

// RecipientPrivateKey implements KeyProvider.
func (p *LocalKeyProvider) RecipientPrivateKey(id KeyID) (*RecipientPrivateKey, error) {
	return lookup(p, p.recipientPrivate, id)
}

// PreSharedKey implements KeyProvider.
func (p *LocalKeyProvider) PreSharedKey(id KeyID) (*PreSharedKey, error) {
	return lookup(p, p.psks, id)
}

// SignerPublicKey implements KeyProvider.
func (p *LocalKeyProvider) SignerPublicKey(id KeyID) (*SignerPublicKey, error) {
	return lookup(p, p.signerPublic, id)
}

// SignerPrivateKey implements KeyProvider.
func (p *LocalKeyProvider) SignerPrivateKey(id KeyID) (*SignerPrivateKey, error) {
	return lookup(p, p.signerPrivate, id)
}

// The reader's lookups (spec section 9): any error, panic, nil key, or key
// with another key ID or suite counts as "not held".

func readerRecipientKey(p KeyProvider, id KeyID, suite *WrapSuite) (k *RecipientPrivateKey) {
	defer func() {
		if recover() != nil {
			k = nil
		}
	}()
	k, err := p.RecipientPrivateKey(id)
	if err != nil || k == nil || k.public == nil || k.KeyID() != id || k.Suite() != suite {
		return nil
	}
	return k
}

func readerPSK(p KeyProvider, id KeyID) (psk *PreSharedKey) {
	defer func() {
		if recover() != nil {
			psk = nil
		}
	}()
	psk, err := p.PreSharedKey(id)
	if err != nil || !psk.usable() {
		return nil
	}
	return psk
}

func readerSignerKey(p KeyProvider, id KeyID, suite *SignatureSuite) (k *SignerPublicKey) {
	defer func() {
		if recover() != nil {
			k = nil
		}
	}()
	k, err := p.SignerPublicKey(id)
	if err != nil || k == nil || k.key == nil || k.KeyID() != id || k.Suite() != suite {
		return nil
	}
	return k
}
