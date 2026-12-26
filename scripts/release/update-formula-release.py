#!/usr/bin/env python3
import argparse
import pathlib
import re


def replace_once(text: str, pattern: str, replacement: str, label: str) -> str:
    updated, count = re.subn(pattern, replacement, text, flags=re.MULTILINE)
    if count != 1:
        raise SystemExit(f"failed to update {label} in formula")
    return updated


def sync_bottle_root_url(text: str, version: str) -> str:
    pattern = r'(^    root_url "https://github\.com/pkoch/homebrew-tap/releases/download/file-snitch-)[^"]+(")$'
    replacement = rf'\g<1>{version}\2'
    return replace_once(text, pattern, replacement, "bottle root URL")


def sync_rust_build(text: str) -> str:
    # The first Rust release also updates the previous tap recipe. Match the
    # compiler to its install command so other build dependencies stay intact.
    command = r'^    system "(\w+)", "(?:build|install)", \*std_\1_args$'
    tools = re.findall(command, text, re.MULTILINE)
    if len(tools) != 1:
        raise SystemExit("expected one build command in formula")
    compiler = "rust" if tools[0] == "cargo" else tools[0]
    text = replace_once(
        text,
        rf'^  depends_on "{compiler}(?:@[\d.]+)?" => :build$',
        '  depends_on "rust" => :build',
        "Rust build dependency",
    )
    return replace_once(
        text, command, '    system "cargo", "install", *std_cargo_args', "Cargo install command"
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--formula", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--source-url", required=True)
    args = parser.parse_args()

    path = pathlib.Path(args.formula)
    text = path.read_text(encoding="utf-8")
    start_marker = "  # stable-release-start\n"
    end_marker = "  # stable-release-end\n"

    start = text.find(start_marker)
    end = text.find(end_marker)
    if start == -1 or end == -1 or end < start:
        raise SystemExit("missing stable release markers in formula")

    replacement = (
        f"{start_marker}"
        f"  url \"{args.source_url}\"\n"
        f"  sha256 \"{args.sha256}\"\n"
        f"{end_marker}"
    )
    updated = text[:start] + replacement + text[end + len(end_marker) :]
    updated = sync_rust_build(updated)
    updated = sync_bottle_root_url(updated, args.version)
    path.write_text(updated, encoding="utf-8")


if __name__ == "__main__":
    main()
