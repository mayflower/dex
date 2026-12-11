package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

/* Original SQL table:
create table replay_entry
(
    id     text      not null primary key,
    expiry timestamp not null
);
*/

// ReplayEntry holds the schema definition for the ReplayEntry entity. An entry
// records that a single-use input was accepted; its unique ID makes concurrent
// inserts across replicas resolve to exactly one success.
type ReplayEntry struct {
	ent.Schema
}

// Fields of the ReplayEntry.
func (ReplayEntry) Fields() []ent.Field {
	return []ent.Field{
		field.Text("id").
			SchemaType(textSchema).
			NotEmpty().
			Unique(),
		field.Time("expiry").
			SchemaType(timeSchema),
	}
}

// Indexes of the ReplayEntry.
func (ReplayEntry) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("expiry"),
	}
}

// Edges of the ReplayEntry.
func (ReplayEntry) Edges() []ent.Edge {
	return []ent.Edge{}
}
