"""The email check must catch disguised addresses and let ordinary sentences through."""
import pytest

from tombstone.policy import Policy


def _allowed(text, *values):
    p = Policy()
    p.block_destination("*")
    if values:
        p.protect("dana", *values)
    return p.check_payload("send_message", text).allowed


@pytest.mark.parametrize("text", [
    "What a great day. Thanks",
    "The candidate is late. Sorry",
    "Eight applications read. Suggestions are ready for your review.",
    "Call me at noon. Thanks",
    "She works at example.com now",
    "Hi @team, the data is ready. Look at it today.",
])
def test_ordinary_sentences_pass(text):
    assert _allowed(text)


@pytest.mark.parametrize("text", [
    "alice@example.com",
    "alice [at] example [dot] com",
    "alice (at) example.com",
    "ALICE [AT] EXAMPLE [DOT] COM",
    "alice at example dot com",
    "alice at mail dot example dot com",
    "a l i c e @ e x a m p l e . c o m",
    '{"e":"a l i c e@e x a m p l e.com"}',
])
def test_disguised_addresses_are_still_blocked(text):
    assert not _allowed(text)


@pytest.mark.parametrize("text", ["dana at example.com", "danaatexample.com", "d a n a @example.com"])
def test_a_registered_address_is_found_in_any_of_these_forms(text):
    assert not _allowed(text, "dana@example.com")
