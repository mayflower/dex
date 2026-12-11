package etcd

import (
	"context"
	"encoding/json"

	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/dexidp/dex/storage"
)

func (c *conn) CreateResource(ctx context.Context, r storage.Resource) error {
	ctx, cancel := context.WithTimeout(ctx, defaultStorageTimeout)
	defer cancel()
	return c.txnCreate(ctx, keyID(resourcePrefix, r.ID), r)
}

func (c *conn) GetResource(ctx context.Context, id string) (r storage.Resource, err error) {
	ctx, cancel := context.WithTimeout(ctx, defaultStorageTimeout)
	defer cancel()
	err = c.getKey(ctx, keyID(resourcePrefix, id), &r)
	return r, err
}

func (c *conn) UpdateResource(ctx context.Context, id string, updater func(r storage.Resource) (storage.Resource, error)) error {
	ctx, cancel := context.WithTimeout(ctx, defaultStorageTimeout)
	defer cancel()
	return c.txnUpdate(ctx, keyID(resourcePrefix, id), func(currentValue []byte) ([]byte, error) {
		if len(currentValue) == 0 {
			return nil, storage.ErrNotFound
		}
		var current storage.Resource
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

func (c *conn) DeleteResource(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(ctx, defaultStorageTimeout)
	defer cancel()
	return c.deleteKey(ctx, keyID(resourcePrefix, id))
}

func (c *conn) ListResources(ctx context.Context) (resources []storage.Resource, err error) {
	ctx, cancel := context.WithTimeout(ctx, defaultStorageTimeout)
	defer cancel()
	res, err := c.db.Get(ctx, resourcePrefix, clientv3.WithPrefix())
	if err != nil {
		return nil, err
	}
	for _, v := range res.Kvs {
		var r storage.Resource
		if err := json.Unmarshal(v.Value, &r); err != nil {
			return nil, err
		}
		resources = append(resources, r)
	}
	return resources, nil
}
