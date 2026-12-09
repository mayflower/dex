package kubernetes

import (
	"context"
	"fmt"

	"github.com/dexidp/dex/storage"
)

func (cli *client) CreateAuthorizationControl(ctx context.Context, c storage.AuthorizationControl) error {
	return cli.post(resourceAuthzControl, cli.fromStorageAuthorizationControl(c))
}

func (cli *client) getAuthorizationControl(id string) (AuthorizationControl, error) {
	var c AuthorizationControl
	if err := cli.get(resourceAuthzControl, cli.idToName(id), &c); err != nil {
		return AuthorizationControl{}, err
	}
	if c.ID != id {
		return AuthorizationControl{}, fmt.Errorf("get authorization control: ID %q mapped to control with ID %q", id, c.ID)
	}
	return c, nil
}

func (cli *client) GetAuthorizationControl(ctx context.Context, id string) (storage.AuthorizationControl, error) {
	c, err := cli.getAuthorizationControl(id)
	if err != nil {
		return storage.AuthorizationControl{}, err
	}
	return toStorageAuthorizationControl(c), nil
}

func (cli *client) ListAuthorizationControls(ctx context.Context) ([]storage.AuthorizationControl, error) {
	var list AuthorizationControlList
	if err := cli.list(resourceAuthzControl, &list); err != nil {
		return nil, fmt.Errorf("failed to list authorization controls: %v", err)
	}
	controls := make([]storage.AuthorizationControl, len(list.Controls))
	for i, c := range list.Controls {
		controls[i] = toStorageAuthorizationControl(c)
	}
	return controls, nil
}

func (cli *client) UpdateAuthorizationControl(ctx context.Context, id string, updater func(old storage.AuthorizationControl) (storage.AuthorizationControl, error)) error {
	return retryOnConflict(ctx, func() error {
		c, err := cli.getAuthorizationControl(id)
		if err != nil {
			return err
		}
		updated, err := updater(toStorageAuthorizationControl(c))
		if err != nil {
			return err
		}
		updated.ID = c.ID
		obj := cli.fromStorageAuthorizationControl(updated)
		obj.ObjectMeta = c.ObjectMeta
		return cli.put(resourceAuthzControl, c.ObjectMeta.Name, obj)
	})
}
