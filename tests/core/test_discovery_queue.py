from src.backend.core.discovery_queue import ANALYZE, COMPLETE, DISCOVER, DOWNLOAD, EXTRACT_REFS, DiscoveryQueue


def test_queue_deduplicates_and_tracks_states():
    queue = DiscoveryQueue()

    assert queue.enqueue("https://example.com/app.js") is True
    assert queue.enqueue("https://example.com/app.js") is False
    assert queue.is_seen("https://example.com/app.js") is True

    item = queue.mark("https://example.com/app.js", DOWNLOAD, source="seed")
    assert item["state"] == DOWNLOAD
    assert item["metadata"]["source"] == "seed"

    queue.record_reference("https://example.com/app.js", "https://example.com/vendor.js")
    assert "https://example.com/vendor.js" in queue.get_references("https://example.com/app.js")

    queue.complete("https://example.com/app.js")
    assert queue.get("https://example.com/app.js")["state"] == COMPLETE


def test_queue_returns_pending_resources_in_order():
    queue = DiscoveryQueue()
    queue.enqueue("https://a.test/1")
    queue.enqueue("https://a.test/2")
    queue.enqueue("https://a.test/3")

    assert queue.pending() == ["https://a.test/1", "https://a.test/2", "https://a.test/3"]
    assert queue.next() == "https://a.test/1"
    assert queue.get("https://a.test/1")["state"] == DOWNLOAD


def test_queue_supports_full_lifecycle_values():
    queue = DiscoveryQueue()
    queue.enqueue("https://a.test/landing")
    queue.set_state("https://a.test/landing", DISCOVER)
    queue.set_state("https://a.test/landing", DOWNLOAD)
    queue.set_state("https://a.test/landing", ANALYZE)
    queue.set_state("https://a.test/landing", EXTRACT_REFS)
    queue.set_state("https://a.test/landing", COMPLETE)

    assert queue.get("https://a.test/landing")["state"] == COMPLETE
    assert queue.stats()["COMPLETE"] == 1
