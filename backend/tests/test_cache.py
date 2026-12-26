import pytest
from hidden_core.cache import MemoryCache
def test_memory_cache_round_trip():
    cache=MemoryCache(); cache.set_json("a",{"v":1},10)
    assert cache.get_json("a")=={"v":1}
def test_memory_cache_rejects_invalid_ttl():
    with pytest.raises(ValueError): MemoryCache().set_json("a",{},0)
