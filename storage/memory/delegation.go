package memory

import (
	"context"

	"github.com/dexidp/dex/storage"
)

func (s *memStorage) CreateDelegation(ctx context.Context, d storage.Delegation) (err error) {
	s.tx(func() {
		if _, ok := s.delegations[d.ID]; ok {
			err = storage.ErrAlreadyExists
			return
		}
		s.delegations[d.ID] = d
	})
	return
}

func (s *memStorage) GetDelegation(ctx context.Context, id string) (d storage.Delegation, err error) {
	s.tx(func() {
		var ok bool
		if d, ok = s.delegations[id]; !ok {
			err = storage.ErrNotFound
		}
	})
	return
}

func (s *memStorage) ListDelegations(ctx context.Context) (delegations []storage.Delegation, err error) {
	s.tx(func() {
		for _, d := range s.delegations {
			delegations = append(delegations, d)
		}
	})
	return
}

func (s *memStorage) DeleteDelegation(ctx context.Context, id string) (err error) {
	s.tx(func() {
		if _, ok := s.delegations[id]; !ok {
			err = storage.ErrNotFound
			return
		}
		delete(s.delegations, id)
	})
	return
}
