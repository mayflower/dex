package client

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/ent/db"
)

func toStorageResource(r *db.OAuthResource) (storage.Resource, error) {
	res := storage.Resource{
		ID:                  r.ID,
		Name:                r.Name,
		Scopes:              r.Scopes,
		AccessTokenLifetime: time.Duration(r.AccessTokenLifetime),
		RequireDPoP:         r.RequireDpop,
	}
	if len(r.Grants) > 0 {
		if err := json.Unmarshal(r.Grants, &res.Grants); err != nil {
			return storage.Resource{}, fmt.Errorf("decode resource grants: %w", err)
		}
	}
	if len(r.Workloads) > 0 {
		if err := json.Unmarshal(r.Workloads, &res.Workloads); err != nil {
			return storage.Resource{}, fmt.Errorf("decode resource workloads: %w", err)
		}
	}
	if len(r.AuthorizationDetailTypes) > 0 {
		if err := json.Unmarshal(r.AuthorizationDetailTypes, &res.AuthorizationDetailTypes); err != nil {
			return storage.Resource{}, fmt.Errorf("decode resource authorization details types: %w", err)
		}
	}
	return res, nil
}

func encodeDetailTypes(types []storage.AuthorizationDetailType) ([]byte, error) {
	if len(types) == 0 {
		return nil, nil
	}
	b, err := json.Marshal(types)
	if err != nil {
		return nil, fmt.Errorf("encode resource authorization details types: %w", err)
	}
	return b, nil
}

// encodeDetails stores authorization details as JSON, nil for none.
func encodeDetails(details []storage.AuthorizationDetail) []byte {
	if len(details) == 0 {
		return nil
	}
	b, err := json.Marshal(details)
	if err != nil {
		// A slice of plain strings always marshals.
		panic(err)
	}
	return b
}

// encodeAuthContext stores an authentication context as JSON, nil for none.
func encodeAuthContext(c storage.AuthContext) []byte {
	if c.IsZero() {
		return nil
	}
	b, err := json.Marshal(c)
	if err != nil {
		// Strings, a bool and a time always marshal.
		panic(err)
	}
	return b
}

// decodeAuthContext reads a stored authentication context. A value that
// does not decode yields a context that asserts nothing and requires an
// acr value no configuration defines, so a requirement is never lost and
// nothing is vouched for.
func decodeAuthContext(b []byte) storage.AuthContext {
	if len(b) == 0 {
		return storage.AuthContext{}
	}
	var c storage.AuthContext
	if err := json.Unmarshal(b, &c); err != nil {
		return storage.AuthContext{RequestedACR: []string{""}}
	}
	return c
}

// decodeDetails reads stored authorization details. A value that does not
// decode yields one empty detail, which no resource contract accepts, so
// the authorization fails instead of losing its restrictions.
func decodeDetails(b []byte) []storage.AuthorizationDetail {
	if len(b) == 0 {
		return nil
	}
	var details []storage.AuthorizationDetail
	if err := json.Unmarshal(b, &details); err != nil {
		return []storage.AuthorizationDetail{{}}
	}
	return details
}

func encodeGrants(grants []storage.ResourceGrant) ([]byte, error) {
	if len(grants) == 0 {
		return nil, nil
	}
	b, err := json.Marshal(grants)
	if err != nil {
		return nil, fmt.Errorf("encode resource grants: %w", err)
	}
	return b, nil
}

func encodeWorkloads(workloads []storage.WorkloadGrant) ([]byte, error) {
	if len(workloads) == 0 {
		return nil, nil
	}
	b, err := json.Marshal(workloads)
	if err != nil {
		return nil, fmt.Errorf("encode resource workloads: %w", err)
	}
	return b, nil
}

// CreateResource saves a resource into the database.
func (d *Database) CreateResource(ctx context.Context, r storage.Resource) error {
	grants, err := encodeGrants(r.Grants)
	if err != nil {
		return err
	}
	workloads, err := encodeWorkloads(r.Workloads)
	if err != nil {
		return err
	}
	types, err := encodeDetailTypes(r.AuthorizationDetailTypes)
	if err != nil {
		return err
	}
	_, err = d.client.OAuthResource.Create().
		SetID(r.ID).
		SetName(r.Name).
		SetScopes(r.Scopes).
		SetAccessTokenLifetime(int64(r.AccessTokenLifetime)).
		SetGrants(grants).
		SetRequireDpop(r.RequireDPoP).
		SetWorkloads(workloads).
		SetAuthorizationDetailTypes(types).
		Save(ctx)
	if err != nil {
		return convertDBError("create resource: %w", err)
	}
	return nil
}

// GetResource extracts a resource from the database by id.
func (d *Database) GetResource(ctx context.Context, id string) (storage.Resource, error) {
	r, err := d.client.OAuthResource.Get(ctx, id)
	if err != nil {
		return storage.Resource{}, convertDBError("get resource: %w", err)
	}
	return toStorageResource(r)
}

// ListResources extracts all resources from the database.
func (d *Database) ListResources(ctx context.Context) ([]storage.Resource, error) {
	rows, err := d.client.OAuthResource.Query().All(ctx)
	if err != nil {
		return nil, convertDBError("list resources: %w", err)
	}
	resources := make([]storage.Resource, 0, len(rows))
	for _, row := range rows {
		r, err := toStorageResource(row)
		if err != nil {
			return nil, err
		}
		resources = append(resources, r)
	}
	return resources, nil
}

// DeleteResource deletes a resource from the database by id.
func (d *Database) DeleteResource(ctx context.Context, id string) error {
	if err := d.client.OAuthResource.DeleteOneID(id).Exec(ctx); err != nil {
		return convertDBError("delete resource: %w", err)
	}
	return nil
}

// UpdateResource changes a resource by id using an updater function.
func (d *Database) UpdateResource(ctx context.Context, id string, updater func(old storage.Resource) (storage.Resource, error)) error {
	tx, err := d.BeginTx(ctx)
	if err != nil {
		return convertDBError("update resource tx: %w", err)
	}
	row, err := tx.OAuthResource.Get(ctx, id)
	if err != nil {
		return rollback(tx, "update resource database: %w", err)
	}
	current, err := toStorageResource(row)
	if err != nil {
		return rollback(tx, "update resource decoding: %w", err)
	}
	updated, err := updater(current)
	if err != nil {
		return rollback(tx, "update resource updating: %w", err)
	}
	grants, err := encodeGrants(updated.Grants)
	if err != nil {
		return rollback(tx, "update resource encoding: %w", err)
	}
	workloads, err := encodeWorkloads(updated.Workloads)
	if err != nil {
		return rollback(tx, "update resource encoding: %w", err)
	}
	types, err := encodeDetailTypes(updated.AuthorizationDetailTypes)
	if err != nil {
		return rollback(tx, "update resource encoding: %w", err)
	}
	_, err = tx.OAuthResource.UpdateOneID(id).
		SetName(updated.Name).
		SetScopes(updated.Scopes).
		SetAccessTokenLifetime(int64(updated.AccessTokenLifetime)).
		SetGrants(grants).
		SetRequireDpop(updated.RequireDPoP).
		SetWorkloads(workloads).
		SetAuthorizationDetailTypes(types).
		Save(ctx)
	if err != nil {
		return rollback(tx, "update resource uploading: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return rollback(tx, "update resource commit: %w", err)
	}
	return nil
}
