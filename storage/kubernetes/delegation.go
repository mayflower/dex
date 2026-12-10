package kubernetes

import (
	"context"
	"fmt"

	"github.com/dexidp/dex/storage"
)

func (cli *client) CreateDelegation(ctx context.Context, d storage.Delegation) error {
	return cli.post(resourceDelegation, cli.fromStorageDelegation(d))
}

func (cli *client) GetDelegation(ctx context.Context, id string) (storage.Delegation, error) {
	var d Delegation
	if err := cli.get(resourceDelegation, cli.idToName(id), &d); err != nil {
		return storage.Delegation{}, err
	}
	if d.ID != id {
		return storage.Delegation{}, fmt.Errorf("get delegation: ID %q mapped to delegation with ID %q", id, d.ID)
	}
	return d.Delegation, nil
}

func (cli *client) ListDelegations(ctx context.Context) ([]storage.Delegation, error) {
	var list DelegationList
	if err := cli.list(resourceDelegation, &list); err != nil {
		return nil, fmt.Errorf("failed to list delegations: %v", err)
	}
	delegations := make([]storage.Delegation, len(list.Delegations))
	for i, d := range list.Delegations {
		delegations[i] = d.Delegation
	}
	return delegations, nil
}

func (cli *client) DeleteDelegation(ctx context.Context, id string) error {
	// Read first: the name is a hash, and a colliding object of another ID
	// must not be deleted.
	if _, err := cli.GetDelegation(ctx, id); err != nil {
		return err
	}
	return cli.delete(resourceDelegation, cli.idToName(id))
}
