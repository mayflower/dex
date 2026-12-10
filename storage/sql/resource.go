package sql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/dexidp/dex/storage"
)

func encodeResource(r storage.Resource) (scopes, grants, workloads []byte, err error) {
	if scopes, err = json.Marshal(r.Scopes); err != nil {
		return nil, nil, nil, fmt.Errorf("marshal resource scopes: %v", err)
	}
	if grants, err = json.Marshal(r.Grants); err != nil {
		return nil, nil, nil, fmt.Errorf("marshal resource grants: %v", err)
	}
	if len(r.Workloads) > 0 {
		if workloads, err = json.Marshal(r.Workloads); err != nil {
			return nil, nil, nil, fmt.Errorf("marshal resource workloads: %v", err)
		}
	}
	return scopes, grants, workloads, nil
}

func (c *conn) CreateResource(ctx context.Context, r storage.Resource) error {
	scopes, grants, workloads, err := encodeResource(r)
	if err != nil {
		return err
	}
	_, err = c.Exec(`
		insert into oauth_resource (
			id, name, scopes, access_token_lifetime, grants, require_dpop, workloads
		)
		values (
			$1, $2, $3, $4, $5, $6, $7
		);
	`, r.ID, r.Name, scopes, int64(r.AccessTokenLifetime), grants, r.RequireDPoP, workloads)
	if err != nil {
		if c.alreadyExistsCheck(err) {
			return storage.ErrAlreadyExists
		}
		return fmt.Errorf("insert resource: %v", err)
	}
	return nil
}

func (c *conn) UpdateResource(ctx context.Context, id string, updater func(r storage.Resource) (storage.Resource, error)) error {
	return c.ExecTx(func(tx *trans) error {
		current, err := getResource(tx, id)
		if err != nil {
			return err
		}
		updated, err := updater(current)
		if err != nil {
			return err
		}
		scopes, grants, workloads, err := encodeResource(updated)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`
			update oauth_resource
			set
				name = $1,
				scopes = $2,
				access_token_lifetime = $3,
				grants = $4,
				require_dpop = $5,
				workloads = $6
			where id = $7;
		`, updated.Name, scopes, int64(updated.AccessTokenLifetime), grants, updated.RequireDPoP, workloads, id)
		if err != nil {
			return fmt.Errorf("update resource: %v", err)
		}
		return nil
	})
}

func (c *conn) GetResource(ctx context.Context, id string) (storage.Resource, error) {
	return getResource(c, id)
}

func getResource(q querier, id string) (storage.Resource, error) {
	return scanResource(q.QueryRow(`
		select id, name, scopes, access_token_lifetime, grants, require_dpop, workloads
		from oauth_resource
		where id = $1;
	`, id))
}

func scanResource(s scanner) (r storage.Resource, err error) {
	var scopes, grants, workloads []byte
	var lifetime int64
	if err = s.Scan(&r.ID, &r.Name, &scopes, &lifetime, &grants, &r.RequireDPoP, &workloads); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return r, storage.ErrNotFound
		}
		return r, fmt.Errorf("select resource: %v", err)
	}
	r.AccessTokenLifetime = time.Duration(lifetime)
	if err := json.Unmarshal(scopes, &r.Scopes); err != nil {
		return r, fmt.Errorf("unmarshal resource scopes: %v", err)
	}
	if err := json.Unmarshal(grants, &r.Grants); err != nil {
		return r, fmt.Errorf("unmarshal resource grants: %v", err)
	}
	if len(workloads) > 0 {
		if err := json.Unmarshal(workloads, &r.Workloads); err != nil {
			return r, fmt.Errorf("unmarshal resource workloads: %v", err)
		}
	}
	return r, nil
}

func (c *conn) ListResources(ctx context.Context) ([]storage.Resource, error) {
	rows, err := c.Query(`
		select id, name, scopes, access_token_lifetime, grants, require_dpop, workloads
		from oauth_resource;
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var resources []storage.Resource
	for rows.Next() {
		r, err := scanResource(rows)
		if err != nil {
			return nil, err
		}
		resources = append(resources, r)
	}
	return resources, rows.Err()
}

func (c *conn) DeleteResource(ctx context.Context, id string) error {
	return c.delete("oauth_resource", "id", id)
}
