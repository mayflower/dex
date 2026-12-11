package memory

import (
	"context"
	"slices"

	"github.com/dexidp/dex/storage"
)

// copyResource detaches the stored value from the caller's slices.
func copyResource(r storage.Resource) storage.Resource {
	r.Scopes = slices.Clone(r.Scopes)
	if r.Grants != nil {
		grants := make([]storage.ResourceGrant, 0, len(r.Grants))
		for _, g := range r.Grants {
			g.GrantTypes = slices.Clone(g.GrantTypes)
			g.Scopes = slices.Clone(g.Scopes)
			grants = append(grants, g)
		}
		r.Grants = grants
	}
	return r
}

func (s *memStorage) CreateResource(ctx context.Context, r storage.Resource) (err error) {
	s.tx(func() {
		if _, ok := s.resources[r.ID]; ok {
			err = storage.ErrAlreadyExists
			return
		}
		s.resources[r.ID] = copyResource(r)
	})
	return
}

func (s *memStorage) GetResource(ctx context.Context, id string) (r storage.Resource, err error) {
	s.tx(func() {
		var ok bool
		if r, ok = s.resources[id]; !ok {
			err = storage.ErrNotFound
			return
		}
		r = copyResource(r)
	})
	return
}

func (s *memStorage) ListResources(ctx context.Context) (resources []storage.Resource, err error) {
	s.tx(func() {
		for _, r := range s.resources {
			resources = append(resources, copyResource(r))
		}
	})
	return
}

func (s *memStorage) DeleteResource(ctx context.Context, id string) (err error) {
	s.tx(func() {
		if _, ok := s.resources[id]; !ok {
			err = storage.ErrNotFound
			return
		}
		delete(s.resources, id)
	})
	return
}

func (s *memStorage) UpdateResource(ctx context.Context, id string, updater func(r storage.Resource) (storage.Resource, error)) (err error) {
	s.tx(func() {
		r, ok := s.resources[id]
		if !ok {
			err = storage.ErrNotFound
			return
		}
		if r, err = updater(copyResource(r)); err == nil {
			r.ID = id
			s.resources[id] = copyResource(r)
		}
	})
	return
}
