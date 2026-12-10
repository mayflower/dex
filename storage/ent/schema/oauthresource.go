package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
)

/* Original SQL table:
create table oauth_resource
(
    id                    text   not null primary key,
    name                  text   not null,
    scopes                bytea  not null,
    access_token_lifetime bigint not null,
    grants                bytea  not null
);
*/

// OAuthResource holds the schema definition for a protected resource (an API)
// that Dex issues resource-bound access tokens for.
type OAuthResource struct {
	ent.Schema
}

// Fields of the OAuthResource.
func (OAuthResource) Fields() []ent.Field {
	return []ent.Field{
		field.Text("id").
			SchemaType(textSchema).
			NotEmpty().
			Unique(),
		field.Text("name").
			SchemaType(textSchema).
			Default(""),
		field.JSON("scopes", []string{}).
			Optional(),
		// Nanoseconds; zero uses the server default.
		field.Int64("access_token_lifetime").
			Default(0),
		// JSON-encoded []storage.ResourceGrant.
		field.Bytes("grants").
			Optional(),
		// Only DPoP-bound access tokens (RFC 9449) for this resource.
		field.Bool("require_dpop").
			Default(false),
		// JSON-encoded []storage.WorkloadGrant (WAG); empty for none.
		field.Bytes("workloads").
			Optional(),
		// JSON-encoded []storage.AuthorizationDetailType (RFC 9396); empty
		// for none.
		field.Bytes("authorization_detail_types").
			Optional(),
	}
}

// Edges of the OAuthResource.
func (OAuthResource) Edges() []ent.Edge {
	return []ent.Edge{}
}
