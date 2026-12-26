"""TTL cache abstraction with optional Redis; authorization decisions are not cached by default."""
import json, os, threading, time
from typing import Any, Protocol
class CacheBackend(Protocol):
    def get_json(self, key: str) -> Any | None: ...
    def set_json(self, key: str, value: Any, ttl_seconds: int) -> None: ...
    def delete(self, key: str) -> None: ...
class MemoryCache:
    def __init__(self, max_entries=None):
        self.max_entries = max_entries or max(100, int(os.getenv("HC_MEMORY_CACHE_MAX_ENTRIES", "2000")))
        self._items={}; self._lock=threading.RLock()
    def get_json(self,key):
        with self._lock:
            item=self._items.get(key)
            if item is None: return None
            deadline,raw=item
            if deadline<=time.monotonic(): self._items.pop(key,None); return None
            return json.loads(raw)
    def set_json(self,key,value,ttl_seconds=60):
        if ttl_seconds<=0: raise ValueError("ttl_seconds must be positive")
        with self._lock:
            now=time.monotonic()
            for expired in [k for k,(deadline,_) in self._items.items() if deadline<=now]: self._items.pop(expired,None)
            self._items.pop(key,None)
            while len(self._items) >= self.max_entries: self._items.pop(next(iter(self._items)))
            self._items[key]=(now+ttl_seconds,json.dumps(value,separators=(",",":")) )
    def delete(self,key):
        with self._lock: self._items.pop(key,None)
    def stats(self):
        with self._lock:
            now=time.monotonic()
            for k in [k for k,(d,_) in self._items.items() if d<=now]: self._items.pop(k,None)
            return {"backend":"memory","entries":len(self._items),"max_entries":self.max_entries}
class RedisCache:
    def __init__(self,url,prefix="hidden-core:"):
        try: from redis import Redis
        except ImportError as exc: raise RuntimeError("Install hidden-core[redis]") from exc
        self.client=Redis.from_url(url,decode_responses=True,socket_connect_timeout=2); self.prefix=prefix
    def get_json(self,key):
        raw=self.client.get(self.prefix+key); return json.loads(raw) if raw is not None else None
    def set_json(self,key,value,ttl_seconds=60):
        if ttl_seconds<=0: raise ValueError("ttl_seconds must be positive")
        self.client.set(self.prefix+key,json.dumps(value,separators=(",",":")),ex=ttl_seconds)
    def delete(self,key): self.client.delete(self.prefix+key)
    def stats(self): return {"backend":"redis","entries":int(self.client.dbsize())}
def build_cache():
    url=os.getenv("HC_REDIS_URL")
    return RedisCache(url) if url else MemoryCache()
