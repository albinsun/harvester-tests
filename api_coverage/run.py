import argparse
import json
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import urlopen


OPENAPI_HTTP_METHODS = (
    "get",
    "put",
    "post",
    "delete",
    "options",
    "head",
    "patch",
    "trace",
)
URL_TIMEOUT = 30


def describe_source(source):
    """Resolve local paths and redact URL credentials, query values, and fragments."""
    parts = urlsplit(source)
    if parts.scheme.lower() not in ("http", "https"):
        return str(Path(source).expanduser().resolve())

    netloc = parts.netloc
    if "@" in netloc:
        netloc = "[REDACTED]@" + netloc.rsplit("@", 1)[1]
    query = urlencode(
        [
            (key, "[REDACTED]" if value else "")
            for key, value in parse_qsl(parts.query, keep_blank_values=True)
        ],
        safe="[]",
    )
    fragment = "[REDACTED]" if parts.fragment else ""
    return urlunsplit((parts.scheme, netloc, parts.path, query, fragment))


def read_openapi(source):
    """Read an OpenAPI JSON file or HTTP(S) URL without disabling TLS verification."""
    if urlsplit(source).scheme.lower() in ("http", "https"):
        with urlopen(source, timeout=URL_TIMEOUT) as response:
            return json.load(response)

    with Path(source).expanduser().open(encoding="utf-8") as stream:
        return json.load(stream)


def print_summary(spec, source):
    """Print OpenAPI metadata and the HTTP methods defined for each path."""
    info = spec.get("info", {})
    print("OpenAPI information")
    print(f"Source: {source}")
    print(f"OpenAPI: {spec.get('openapi', '(not provided)')}")
    for field in ("title", "description", "version"):
        print(f"{field.capitalize()}: {info.get(field, '(not provided)')}")

    print("\nAPI paths and methods")
    for path, path_item in spec.get("paths", {}).items():
        methods = [
            method.upper() for method in OPENAPI_HTTP_METHODS if method in path_item
        ]
        print(f"{path}: {', '.join(methods) if methods else '(no HTTP methods)'}")


def main():
    """Read a local or remote OpenAPI JSON document and display its summary."""
    parser = argparse.ArgumentParser(description=__doc__ or "Summarize Harvester APIs.")
    parser.add_argument(
        "swagger_file",
        nargs="?",
        default=str(Path(__file__).with_name("swagger.json")),
        help="OpenAPI JSON file or HTTP(S) URL (default: swagger.json next to this script)",
    )
    args = parser.parse_args()
    try:
        source = describe_source(args.swagger_file)
        spec = read_openapi(args.swagger_file)
    except HTTPError as exc:
        parser.error(f"Cannot read OpenAPI document: HTTP {exc.code}")
    except (OSError, UnicodeError, ValueError) as exc:
        # Exception text may contain URLs or response content with secrets.
        parser.error(f"Cannot read OpenAPI document: {type(exc).__name__}")

    print_summary(spec, source)


if __name__ == "__main__":
    main()
