from sshhoneypot.limits import ConnectionLimiter


def test_per_ip_limit():
    limiter = ConnectionLimiter(max_total=10, max_per_ip=2)
    assert limiter.try_acquire("1.1.1.1") is None
    assert limiter.try_acquire("1.1.1.1") is None
    assert limiter.try_acquire("1.1.1.1") == "max_connections_per_ip"
    assert limiter.try_acquire("2.2.2.2") is None  # other IPs unaffected


def test_total_limit():
    limiter = ConnectionLimiter(max_total=2, max_per_ip=5)
    assert limiter.try_acquire("1.1.1.1") is None
    assert limiter.try_acquire("2.2.2.2") is None
    assert limiter.try_acquire("3.3.3.3") == "max_connections"


def test_release_frees_a_slot():
    limiter = ConnectionLimiter(max_total=1, max_per_ip=1)
    assert limiter.try_acquire("1.1.1.1") is None
    assert limiter.try_acquire("1.1.1.1") is not None
    limiter.release("1.1.1.1")
    assert limiter.total == 0
    assert limiter.try_acquire("1.1.1.1") is None


def test_rejected_connections_do_not_consume_slots():
    limiter = ConnectionLimiter(max_total=1, max_per_ip=1)
    limiter.try_acquire("1.1.1.1")
    for _ in range(10):
        limiter.try_acquire("1.1.1.1")
    limiter.release("1.1.1.1")
    assert limiter.total == 0


def test_releasing_unknown_ip_is_harmless():
    limiter = ConnectionLimiter(max_total=1, max_per_ip=1)
    limiter.release("9.9.9.9")
    assert limiter.total == 0
