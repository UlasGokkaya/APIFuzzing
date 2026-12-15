package generator

import "apifuzz/internal/model"

// validGen emits the single baseline request: every param and body field
// carries a schema-conforming value.
type validGen struct{}

func (validGen) Name() model.Category { return model.CatValid }

func (validGen) Generate(ep model.Endpoint, seed uint64) []model.FuzzCase {
	b := newBuilder(ep, model.CatValid, seed)

	var body any
	if ep.Body != nil {
		body = ValidValue(ep.Body, b.r)
	}
	return []model.FuzzCase{
		b.add("fully valid request", validParams(ep, b.r), body),
	}
}
