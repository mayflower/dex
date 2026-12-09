package memory

import (
	"context"

	"github.com/dexidp/dex/storage"
)

func (s *memStorage) CreateAuthorizationControl(ctx context.Context, c storage.AuthorizationControl) (err error) {
	s.tx(func() {
		if _, ok := s.authzControls[c.ID]; ok {
			err = storage.ErrAlreadyExists
			return
		}
		s.authzControls[c.ID] = c
	})
	return
}

func (s *memStorage) GetAuthorizationControl(ctx context.Context, id string) (c storage.AuthorizationControl, err error) {
	s.tx(func() {
		var ok bool
		if c, ok = s.authzControls[id]; !ok {
			err = storage.ErrNotFound
		}
	})
	return
}

func (s *memStorage) ListAuthorizationControls(ctx context.Context) (controls []storage.AuthorizationControl, err error) {
	s.tx(func() {
		for _, c := range s.authzControls {
			controls = append(controls, c)
		}
	})
	return
}

func (s *memStorage) UpdateAuthorizationControl(ctx context.Context, id string, updater func(c storage.AuthorizationControl) (storage.AuthorizationControl, error)) (err error) {
	s.tx(func() {
		c, ok := s.authzControls[id]
		if !ok {
			err = storage.ErrNotFound
			return
		}
		if c, err = updater(c); err == nil {
			c.ID = id
			s.authzControls[id] = c
		}
	})
	return
}
