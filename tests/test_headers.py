"""Tests for --header parsing and ${ENV_VAR} expansion."""

import pytest

from promptshield.headers import HeaderError, expand_env, parse_header


def test_parse_header_splits_name_and_value():
    assert parse_header("Authorization: Bearer abc") == ("Authorization", "Bearer abc")


def test_value_may_contain_colons():
    assert parse_header("X-Url: http://a:1/x") == ("X-Url", "http://a:1/x")


def test_env_reference_is_expanded():
    value = expand_env("Bearer ${TOKEN}", {"TOKEN": "t123"})
    assert value == "Bearer t123"
    assert parse_header("Authorization: Bearer ${TOKEN}", {"TOKEN": "t123"}) == (
        "Authorization",
        "Bearer t123",
    )


def test_missing_env_variable_is_rejected():
    with pytest.raises(HeaderError, match="TOKEN is not set"):
        parse_header("Authorization: Bearer ${TOKEN}", {})


def test_header_without_a_colon_is_rejected():
    with pytest.raises(HeaderError):
        parse_header("just-some-text")


def test_bad_header_names_are_rejected():
    for bad in ("Bad Name: v", ": v", "Na/me: v"):
        with pytest.raises(HeaderError):
            parse_header(bad)


def test_line_breaks_in_values_are_rejected():
    with pytest.raises(HeaderError, match="line break"):
        parse_header("X-Key: ${V}", {"V": "a\nInjected: yes"})


def test_dollar_without_braces_is_left_alone():
    assert parse_header("X-Home: $HOME", {"HOME": "/root"}) == ("X-Home", "$HOME")
