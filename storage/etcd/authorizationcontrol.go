package etcd

import (
	"context"
	"encoding/json"

	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/dexidp/dex/storage"
)

func (c *conn) CreateAuthorizationControl(ctx context.Context, ac storage.AuthorizationControl) error {
	ctx, cancel := context.WithTimeout(ctx, defaultStorageTimeout)
	defer cancel()
	return c.txnCreate(ctx, keyID(authzControlPrefix, ac.ID), ac)
}

func (c *conn) GetAuthorizationControl(ctx context.Context, id string) (ac storage.AuthorizationControl, err error) {
	ctx, cancel := context.WithTimeout(ctx, defaultStorageTimeout)
	defer cancel()
	err = c.getKey(ctx, keyID(authzControlPrefix, id), &ac)
	return ac, err
}

func (c *conn) UpdateAuthorizationControl(ctx context.Context, id string, updater func(ac storage.AuthorizationControl) (storage.AuthorizationControl, error)) error {
	ctx, cancel := context.WithTimeout(ctx, defaultStorageTimeout)
	defer cancel()
	return c.txnUpdate(ctx, keyID(authzControlPrefix, id), func(currentValue []byte) ([]byte, error) {
		if len(currentValue) == 0 {
			return nil, storage.ErrNotFound
		}
		var current storage.AuthorizationControl
		if err := json.Unmarshal(currentValue, &current); err != nil {
			return nil, err
		}
		updated, err := updater(current)
		if err != nil {
			return nil, err
		}
		updated.ID = id
		return json.Marshal(updated)
	})
}

func (c *conn) ListAuthorizationControls(ctx context.Context) (controls []storage.AuthorizationControl, err error) {
	ctx, cancel := context.WithTimeout(ctx, defaultStorageTimeout)
	defer cancel()
	res, err := c.db.Get(ctx, authzControlPrefix, clientv3.WithPrefix())
	if err != nil {
		return nil, err
	}
	for _, v := range res.Kvs {
		var ac storage.AuthorizationControl
		if err := json.Unmarshal(v.Value, &ac); err != nil {
			return nil, err
		}
		controls = append(controls, ac)
	}
	return controls, nil
}
