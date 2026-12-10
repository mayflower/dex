package memory

import (
	"context"
	"slices"

	"github.com/dexidp/dex/storage"
)

// copyResource detaches the stored value from the caller's slices.
func copyResource(r storage.Resource) storage.Resource {
	r.Scopes = slices.Clone(r.Scopes)
	grants := make([]storage.ResourceGrant, 0, len(r.Grants))
	for _, g := range r.Grants {
		g.GrantTypes = slices.Clone(g.GrantTypes)
		g.Scopes = slices.Clone(g.Scopes)
		if g.TokenExchange != nil {
			sources := make([]storage.TokenExchangeSource, 0, len(g.TokenExchange))
			for _, src := range g.TokenExchange {
				src.Audiences = slices.Clone(src.Audiences)
				src.Scopes = slices.Clone(src.Scopes)
				if src.ScopeMappings != nil {
					mappings := make([]storage.TokenExchangeScopeMapping, 0, len(src.ScopeMappings))
					for _, m := range src.ScopeMappings {
						m.Target = slices.Clone(m.Target)
						mappings = append(mappings, m)
					}
					src.ScopeMappings = mappings
				}
				sources = append(sources, src)
			}
			g.TokenExchange = sources
		}
		if g.IDJAG != nil {
			sources := make([]storage.IDJAGSource, 0, len(g.IDJAG))
			for _, src := range g.IDJAG {
				src.Scopes = slices.Clone(src.Scopes)
				src.AuthorizationDetailTypes = slices.Clone(src.AuthorizationDetailTypes)
				sources = append(sources, src)
			}
			g.IDJAG = sources
		}
		grants = append(grants, g)
	}
	if r.Grants != nil {
		r.Grants = grants
	}
	if r.AuthorizationDetailTypes != nil {
		types := make([]storage.AuthorizationDetailType, 0, len(r.AuthorizationDetailTypes))
		for _, t := range r.AuthorizationDetailTypes {
			t.Actions = slices.Clone(t.Actions)
			types = append(types, t)
		}
		r.AuthorizationDetailTypes = types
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
