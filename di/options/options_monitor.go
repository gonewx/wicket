// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package options

import "sync"

type OptionsMonitor[T Entity[T]] interface {
	CurrentValue() (T, error)
	Get(name string) (T, error)
}

type optionsMonitor[T Entity[T]] struct {
	factory OptionsFactory[T]
	mu      sync.RWMutex
	cache   map[string]T
}

func NewOptionsMonitor[T Entity[T]](factory OptionsFactory[T]) OptionsMonitor[T] {
	return &optionsMonitor[T]{
		factory: factory,
		cache:   make(map[string]T),
	}
}

func (m *optionsMonitor[T]) CurrentValue() (T, error) {
	return m.Get(DefaultName)
}

func (m *optionsMonitor[T]) Get(name string) (T, error) {
	if name == "" {
		name = DefaultName
	}
	m.mu.RLock()
	cached, ok := m.cache[name]
	m.mu.RUnlock()
	if ok {
		return cached, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if cached, ok := m.cache[name]; ok {
		return cached, nil
	}
	val, err := m.factory.Create(name)
	if err != nil {
		return val, err
	}
	m.cache[name] = val
	return val, nil
}
