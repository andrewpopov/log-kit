---
kind: fixed
summary: Redacting a long string no longer blocks the process on Node 22
---

The URL query rule used a lookbehind that Node 22 runs at every character, so its cost grew with the square of the string's length: one 16 KB value could block for 100 ms or more. The rule now matches the whole URL and cuts it at the first `?` or `#`. What is redacted is unchanged.
