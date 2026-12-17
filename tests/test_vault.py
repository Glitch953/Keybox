import pytest

from vault import Vault, WrongPassword, generate_password

MASTER = "correct horse battery"


@pytest.fixture
def path(tmp_path):
    return tmp_path / "test.vault"


def test_roundtrip(path):
    Vault.create(MASTER, path).put("github.com", "sam", "s3cret-pass")
    again = Vault.open(MASTER, path)
    assert again.entries["github.com"] == {"username": "sam", "password": "s3cret-pass"}


def test_nothing_readable_in_the_file(path):
    Vault.create(MASTER, path).put("github.com", "sam", "s3cret-pass")
    data = path.read_bytes()
    for secret in (b"github.com", b"sam", b"s3cret-pass", MASTER.encode()):
        assert secret not in data


def test_wrong_password(path):
    Vault.create(MASTER, path)
    with pytest.raises(WrongPassword):
        Vault.open("not the password", path)


def test_tampering_is_detected(path):
    Vault.create(MASTER, path)
    data = bytearray(path.read_bytes())
    data[-1] ^= 1
    path.write_bytes(bytes(data))
    with pytest.raises(WrongPassword):
        Vault.open(MASTER, path)


def test_short_master_and_no_overwrite(path):
    with pytest.raises(ValueError):
        Vault.create("short", path)
    Vault.create(MASTER, path)
    with pytest.raises(FileExistsError):
        Vault.create(MASTER, path)


def test_delete_and_search(path):
    vault = Vault.create(MASTER, path)
    vault.put("GitHub", "a", "x")
    vault.put("gmail", "b", "y")
    assert vault.search("git") == ["GitHub"]
    vault.delete("GitHub")
    assert Vault.open(MASTER, path).search() == ["gmail"]


def test_generator():
    password = generate_password(24)
    assert len(password) == 24
    assert any(c.isdigit() for c in password)
    assert generate_password() != generate_password()
    with pytest.raises(ValueError):
        generate_password(4)
