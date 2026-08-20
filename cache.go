package ums

import (
	"sync"
	"time"
)

// modulesCache provides an in-memory TTL cache for user modules.
// Keyed by JWT ID (jti) to avoid stale data across token refreshes.
type modulesCache struct {
	mu      sync.RWMutex
	entries map[string]*cacheEntry
	ttl     time.Duration
}

type cacheEntry struct {
	modules   []ModuleClaim
	expiresAt time.Time
}

func newModulesCache(ttl time.Duration) *modulesCache {
	return &modulesCache{
		entries: make(map[string]*cacheEntry),
		ttl:     ttl,
	}
}

func (c *modulesCache) get(key string) ([]ModuleClaim, bool) {
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()

	if !ok || time.Now().After(entry.expiresAt) {
		if ok {
			// Expired — clean up
			c.mu.Lock()
			delete(c.entries, key)
			c.mu.Unlock()
		}
		return nil, false
	}
	return entry.modules, true
}

func (c *modulesCache) set(key string, modules []ModuleClaim) {
	c.mu.Lock()
	c.entries[key] = &cacheEntry{
		modules:   modules,
		expiresAt: time.Now().Add(c.ttl),
	}
	c.mu.Unlock()
}

func (c *modulesCache) invalidate(key string) {
	c.mu.Lock()
	delete(c.entries, key)
	c.mu.Unlock()
}

// cleanup removes all expired entries. Call periodically in long-running services.
func (c *modulesCache) cleanup() {
	c.mu.Lock()
	now := time.Now()
	for key, entry := range c.entries {
		if now.After(entry.expiresAt) {
			delete(c.entries, key)
		}
	}
	c.mu.Unlock()
}
