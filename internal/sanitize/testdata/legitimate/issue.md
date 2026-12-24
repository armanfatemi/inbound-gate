### Describe the bug

The build fails, see [the log][log] and the note.[^1] Also [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html#name-methods).

- [ ] works on `main`
- [x] fails on `v1.2`

<details>
<summary>Log output</summary>

```
2026-05-01T10:00:00Z [INFO]: server started
[INFO]: listening
[WARN]: slow
[^a-z]: character class
```

</details>

[INFO]: this is a pasted log line
[WARN]: slow

```php
<?php
$x = $a->b;
echo "<b title=\"hi\">$x</b>";
```

```cpp
auto f = []() { return handlers[i](event, "text"); };
```

```html
<button aria-label="Close" title="Close dialog">x</button>
<video controls>Your browser does not support video.</video>
<picture>text</picture>
```

```xml
<?xml version="1.0"?>
<a b="c d"/>
```

| Option | Default |
|---|---|
| `a` | `<none>` |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="dark.png 1x, dark@2x.png 2x">
  <img alt="Architecture of the system" src="light.png" width="400">
</picture>

<p align="center"><img src="logo.svg" height="60"></p>

> quoted reply
> with two lines

Inline math $a_1 + b$ and a hard break<br>here. Press <kbd>Ctrl</kbd>+<kbd>C</kbd>.

[^1]: The note has two lines
    and a second one.

[log]: https://example.com/log
