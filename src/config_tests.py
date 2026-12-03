import pytest

from .config_defaults import Backend, Token
from .config_validate import validate_tokens

SESH = "0x10Ea9E5303670331Bdddfa66A4cEA47dae4fcF3b"
FOLD = "0xbA8348828e7Ba0B9b914c50CF8B81C2A539243f7"


def test_tokens_default_to_sesh_at_addr_token():
    conf = Backend()
    conf.addr_token = SESH
    assert conf.get_tokens() == [Token("SESH", SESH, 9)]
    validate_tokens(conf)


def test_configured_tokens_replace_the_default():
    conf = Backend()
    conf.addr_token = SESH
    conf.tokens = [Token("SESH", SESH, 9), Token("FOLD", FOLD, 18)]
    assert conf.get_tokens() == conf.tokens
    validate_tokens(conf)


@pytest.mark.parametrize("tokens, message", [
    ([Token("FOLD", FOLD, 18)], "addr_token"),
    ([Token("SESH", SESH, 9), Token("SESH", FOLD, 18)], "repeated symbol"),
    ([Token("SESH", SESH, 9), Token("FOLD", SESH, 18)], "repeated address"),
    ([Token("SESH", SESH, 9), Token("FOLD", FOLD.lower(), 18)], "checksum"),
    ([Token("SESH", SESH, 9), Token("FOLD", FOLD, -1)], "decimals"),
])
def test_invalid_tokens_are_refused(tokens, message):
    conf = Backend()
    conf.addr_token = SESH
    conf.tokens = tokens
    with pytest.raises(AssertionError, match=message):
        validate_tokens(conf)
