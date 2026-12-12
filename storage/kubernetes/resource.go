package kubernetes

import (
	"context"
	"fmt"

	"github.com/dexidp/dex/storage"
)

func (cli *client) CreateResource(ctx context.Context, r storage.Resource) error {
	return cli.post(resourceOAuthResource, cli.fromStorageResource(r))
}

func (cli *client) getOAuthResource(id string) (OAuthResource, error) {
	var r OAuthResource
	if err := cli.get(resourceOAuthResource, cli.resourceName(id), &r); err != nil {
		return OAuthResource{}, err
	}
	if r.ID != id {
		return OAuthResource{}, fmt.Errorf("get resource: ID %q mapped to resource with ID %q", id, r.ID)
	}
	return r, nil
}

func (cli *client) GetResource(ctx context.Context, id string) (storage.Resource, error) {
	r, err := cli.getOAuthResource(id)
	if err != nil {
		return storage.Resource{}, err
	}
	return toStorageResource(r), nil
}

func (cli *client) ListResources(ctx context.Context) ([]storage.Resource, error) {
	var list OAuthResourceList
	if err := cli.list(resourceOAuthResource, &list); err != nil {
		return nil, fmt.Errorf("failed to list resources: %v", err)
	}
	resources := make([]storage.Resource, len(list.Resources))
	for i, r := range list.Resources {
		resources[i] = toStorageResource(r)
	}
	return resources, nil
}

func (cli *client) DeleteResource(ctx context.Context, id string) error {
	// Check for hash collision.
	r, err := cli.getOAuthResource(id)
	if err != nil {
		return err
	}
	return cli.delete(resourceOAuthResource, r.ObjectMeta.Name)
}

func (cli *client) UpdateResource(ctx context.Context, id string, updater func(old storage.Resource) (storage.Resource, error)) error {
	return retryOnConflict(ctx, func() error {
		r, err := cli.getOAuthResource(id)
		if err != nil {
			return err
		}
		updated, err := updater(toStorageResource(r))
		if err != nil {
			return err
		}
		updated.ID = r.ID
		obj := cli.fromStorageResource(updated)
		obj.ObjectMeta = r.ObjectMeta
		return cli.put(resourceOAuthResource, r.ObjectMeta.Name, obj)
	})
}
