---
title: "C11. Use the Progress Callback"
order: 11
status: "draft"
---

To display download or upload progress, pass a `ProgressHandler`. It's a function object that takes one `const httplib::Progress &`. A `Progress` holds both what has been sent and what has been received.

| Member | Meaning |
| --- | --- |
| `uploaded` / `upload_total` | Bytes of the request body sent / its total |
| `downloaded` / `download_total` | Bytes of the response body received / its total |

When the total size isn't known, `upload_total` or `download_total` is 0. Check it before you divide.

## Download progress

```cpp
httplib::Client cli("http://localhost:8080");

auto res = cli.Get("/large-file", [](const httplib::Progress &p) {
  if (p.download_total > 0) {
    std::cout << "\rDownloading: " << p.downloaded * 100 / p.download_total
              << "% (" << p.downloaded << "/" << p.download_total << ")"
              << std::flush;
  } else {
    std::cout << "\rDownloading: " << p.downloaded << " bytes" << std::flush;
  }
  return true; // return false to abort
});
std::cout << std::endl;
```

The callback fires each time data arrives. `download_total` comes from the Content-Length header. For a response without one (chunked transfer, for example), it's called with `download_total` left at 0.

It counts the body bytes as they cross the wire. For a compressed response, that's the size before decompression.

## Upload progress

Uploads use the same callback. Pass it as the last argument to `Post()`, `Put()`, or `Patch()`.

```cpp
httplib::Client cli("http://localhost:8080");

std::string body = load_large_body();

auto res = cli.Post("/upload", body, "application/octet-stream",
  [](const httplib::Progress &p) {
    if (p.upload_total > 0) {
      std::cout << "\rUploading: " << p.uploaded * 100 / p.upload_total << "%"
                << std::flush;
    }
    return true;
  });
std::cout << std::endl;
```

One request can track both directions. While the body is being sent, `downloaded` stays at 0. Once the response starts arriving, `uploaded` keeps its final value and `downloaded` grows.

```cpp
auto res = cli.Post("/convert", httplib::Headers(), body, "video/mp4",
  [&](const char *data, size_t len) {
    out.write(data, static_cast<std::streamsize>(len));
    return true;
  },
  [](const httplib::Progress &p) {
    if (p.downloaded == 0) {
      std::cout << "\rSending: " << p.uploaded << " bytes" << std::flush;
    } else {
      std::cout << "\rReceiving: " << p.downloaded << " bytes" << std::flush;
    }
    return true;
  });
```

## Cancel mid-transfer

Return `false` from the callback to abort the transfer. The result's error is `Error::Canceled`. This is how you wire up a "Cancel" button in a UI: flip a flag, and the next progress tick stops the transfer.

```cpp
std::atomic<bool> cancelled{false};

auto res = cli.Get("/large-file", [&](const httplib::Progress &) {
  return !cancelled.load();
});
```

This works the same way for chunked responses and uploads.

> **Note:** `ContentReceiver` and the progress callback can be used together. When you want to stream to a file and show progress at the same time, pass both.

> For a concrete example of saving to a file, see [C01. Get the response body / save to a file](../c01-get-response-body).
