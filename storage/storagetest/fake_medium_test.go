// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storagetest

import (
	"encoding/json"
	"reflect"
	"time"

	"github.com/gonewx/wicket/storage"
	"github.com/gonewx/wicket/storage/models"
)

// fakeMedium is what the fake adapters keep their records in: every record
// goes through JSON on its way in and out, so a fake shares nothing with its
// caller. The zero value loses nothing.
type fakeMedium struct {
	// flaw changes a record on its way through the operation op, one of the
	// constants below.
	flaw func(op string, record any)
	// likeDatabase returns records the way a database may return them.
	likeDatabase bool
	// missing makes the operation op return nil instead of a record.
	missing func(op string) bool
}

const (
	opStore  = "store"
	opUpdate = "update"
	opRead   = "read"
	opTake   = "take"
	opList   = "list"
)

// through returns the copy of record that op writes or returns.
func through[T any](m *fakeMedium, op string, record *T) *T {
	if m.missing != nil && m.missing(op) {
		return nil
	}
	data, err := json.Marshal(record)
	if err != nil {
		panic(err)
	}
	out := new(T)
	if err := json.Unmarshal(data, out); err != nil {
		panic(err)
	}
	m.apply(op, out)
	return out
}

// throughClient is through for a registration, whose client has a codec.
func throughClient(m *fakeMedium, op string, registration *models.ClientRegistration) (*models.ClientRegistration, error) {
	if m.missing != nil && m.missing(op) {
		return nil, nil
	}
	data, err := storage.EncodeClient(registration.Client)
	if err != nil {
		return nil, err
	}
	out := *registration
	if out.Client, err = storage.DecodeClient(data); err != nil {
		return nil, err
	}
	m.apply(op, &out)
	return &out, nil
}

func (m *fakeMedium) apply(op string, record any) {
	if m.likeDatabase && op != opStore && op != opUpdate {
		asFromDatabase(reflect.ValueOf(record).Elem(), "")
	}
	if m.flaw != nil {
		m.flaw(op, record)
	}
}

// asFromDatabase changes value to an equivalent one a correct adapter may
// return: times in microseconds and in the zone of the connection, nil for an
// empty list and the reverse, and lists without an order in another one. The
// resources of a refresh token keep the difference between empty and nil. The
// lists of a client and the scopes of a consent keep their order, which cases
// of the suite have always compared.
func asFromDatabase(value reflect.Value, field string) {
	if !value.CanSet() {
		return
	}
	if at, ok := value.Interface().(time.Time); ok {
		if !at.IsZero() {
			value.Set(reflect.ValueOf(at.Truncate(time.Microsecond).In(time.FixedZone("database", -5*3600-1800))))
		}
		return
	}
	switch value.Kind() {
	case reflect.Pointer:
		if !value.IsNil() {
			asFromDatabase(value.Elem(), "")
		}
	case reflect.Struct:
		ordered := value.Type() == reflect.TypeFor[models.Client]() || value.Type() == reflect.TypeFor[models.Consent]()
		for i := range value.NumField() {
			name := value.Type().Field(i).Name
			asFromDatabase(value.Field(i), name)
			if list := value.Field(i); list.Kind() == reflect.Slice && list.Type().Elem().Kind() != reflect.Uint8 && list.CanSet() && !ordered {
				reverse(list)
			}
		}
	case reflect.Slice:
		for i := range value.Len() {
			asFromDatabase(value.Index(i), "")
		}
		if value.Len() == 0 && field != "AuthorizedResourceGaps" {
			if value.IsNil() {
				value.Set(reflect.MakeSlice(value.Type(), 0, 0))
			} else {
				value.SetZero()
			}
		}
	case reflect.Map:
		for _, key := range value.MapKeys() {
			asFromDatabase(value.MapIndex(key), "") // reaches what an element points to
		}
		if value.Len() == 0 {
			if value.IsNil() {
				value.Set(reflect.MakeMap(value.Type()))
			} else {
				value.SetZero()
			}
		}
	}
}

func reverse(list reflect.Value) {
	swap := reflect.Swapper(list.Interface())
	for i := range list.Len() / 2 {
		swap(i, list.Len()-1-i)
	}
}
