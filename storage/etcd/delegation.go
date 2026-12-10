package etcd

import (
	"context"
	"encoding/json"

	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/dexidp/dex/storage"
)

func (c *conn) CreateDelegation(ctx context.Context, d storage.Delegation) error {
	ctx, cancel := context.WithTimeout(ctx, defaultStorageTimeout)
	defer cancel()
	return c.txnCreate(ctx, keyID(delegationPrefix, d.ID), d)
}

func (c *conn) GetDelegation(ctx context.Context, id string) (d storage.Delegation, err error) {
	ctx, cancel := context.WithTimeout(ctx, defaultStorageTimeout)
	defer cancel()
	err = c.getKey(ctx, keyID(delegationPrefix, id), &d)
	return d, err
}

func (c *conn) ListDelegations(ctx context.Context) (delegations []storage.Delegation, err error) {
	ctx, cancel := context.WithTimeout(ctx, defaultStorageTimeout)
	defer cancel()
	res, err := c.db.Get(ctx, delegationPrefix, clientv3.WithPrefix())
	if err != nil {
		return nil, err
	}
	for _, v := range res.Kvs {
		var d storage.Delegation
		if err := json.Unmarshal(v.Value, &d); err != nil {
			return nil, err
		}
		delegations = append(delegations, d)
	}
	return delegations, nil
}

func (c *conn) DeleteDelegation(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(ctx, defaultStorageTimeout)
	defer cancel()
	return c.deleteKey(ctx, keyID(delegationPrefix, id))
}
