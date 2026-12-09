package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
)

/* Original SQL table:
create table authorization_control
(
    id   text  not null primary key,
    data bytea not null
);
*/

// AuthorizationControl holds the lifecycle state of one authorization target
// (issuer partition, principal, client, user-client relationship or
// delegation) as a JSON document.
type AuthorizationControl struct {
	ent.Schema
}

// Fields of the AuthorizationControl.
func (AuthorizationControl) Fields() []ent.Field {
	return []ent.Field{
		field.Text("id").
			SchemaType(textSchema).
			NotEmpty().
			Unique(),
		// JSON-encoded storage.AuthorizationControl.
		field.Bytes("data"),
	}
}

// Edges of the AuthorizationControl.
func (AuthorizationControl) Edges() []ent.Edge {
	return []ent.Edge{}
}
