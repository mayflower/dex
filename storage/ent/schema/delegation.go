package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
)

/* Original SQL table:
create table delegation
(
    id   text  not null primary key,
    data bytea not null
);
*/

// Delegation holds a user-to-agent delegation entitlement as a JSON
// document.
type Delegation struct {
	ent.Schema
}

// Fields of the Delegation.
func (Delegation) Fields() []ent.Field {
	return []ent.Field{
		field.Text("id").
			SchemaType(textSchema).
			NotEmpty().
			Unique(),
		// JSON-encoded storage.Delegation.
		field.Bytes("data"),
	}
}

// Edges of the Delegation.
func (Delegation) Edges() []ent.Edge {
	return []ent.Edge{}
}
