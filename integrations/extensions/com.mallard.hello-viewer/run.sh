#!/bin/sh
# Sample signed Wright MDE extension: prints a greeting and the target argument.
printf 'Hello from Wright extension %s -> %s\n' "$WRIGHT_EXTENSION_ID" "$1"
