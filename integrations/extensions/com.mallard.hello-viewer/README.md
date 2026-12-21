# Hello Viewer — sample signed Wright MDE extension

This sample exercises the signed extension registry (`wright-extension-manifest-v1`):
a manifest declaring `command` and `viewer` permissions, an executable entry with a
pinned BLAKE3 hash, and an ML-DSA-65 publisher signature over the canonical manifest.

## Install locally

Copy this directory to `<workspace>/.wright/extensions/com.mallard.hello-viewer/` and
trust the publisher fingerprint in `<workspace>/.wright/extensions/trusted_publishers`
(or `$XDG_DATA_HOME/wright-sde/extension-publishers.txt`):

    e05aacd3b297d2c48715bc0a418ca2ded639568725d14275bb01fd08a9afe69e

## Run

    extension_list  {"workspace_root": "<workspace>"}
    extension_run   {"workspace_root": "<workspace>", "extension_id": "com.mallard.hello-viewer", "args": ["world"]}

Unsigned, tampered, disabled or untrusted-publisher extensions are refused.
