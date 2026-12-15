---
title: "C11. 進捗コールバックを使う"
order: 11
status: "draft"
---

ダウンロードやアップロードの進捗を表示したいときは、`ProgressHandler`を渡します。`const httplib::Progress &`を1つ受け取る関数オブジェクトです。`Progress`には、送った量と受け取った量の両方が入っています。

| メンバー | 意味 |
| --- | --- |
| `uploaded` / `upload_total` | 送ったリクエストボディのバイト数 / その全体 |
| `downloaded` / `download_total` | 受け取ったレスポンスボディのバイト数 / その全体 |

全体の大きさが分からないときは、`upload_total`や`download_total`が0になります。割り算の前に確かめましょう。

## ダウンロードの進捗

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
  return true; // falseを返すとダウンロードを中止
});
std::cout << std::endl;
```

コールバックはデータを受信するたびに呼ばれます。`download_total`はContent-Lengthの値です。chunked転送のようにContent-Lengthのないレスポンスでは、`download_total`が0のまま呼ばれます。

数えるのは、通信路を流れたボディのバイト数です。圧縮されたレスポンスなら、展開する前の大きさで数えます。

## アップロードの進捗

アップロードも同じコールバックです。`Post()`や`Put()`、`Patch()`の最後の引数に渡します。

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

1回のリクエストで、送信と受信の両方を追えます。送っている間は`downloaded`が0のままです。レスポンスを受け取り始めると、`uploaded`は送り終えた値のまま残り、`downloaded`が増えていきます。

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

## 中断する

コールバックから`false`を返すと、転送を中止できます。結果のエラーは`Error::Canceled`です。UI側で「キャンセル」ボタンが押されたら`false`を返す、といった使い方ができます。

```cpp
std::atomic<bool> cancelled{false};

auto res = cli.Get("/large-file", [&](const httplib::Progress &) {
  return !cancelled.load();
});
```

chunked転送のレスポンスやアップロードでも、同じように中止できます。

> **Note:** `ContentReceiver`と進捗コールバックは同時に使えます。ファイルに書き出しながら進捗を表示したいときは、両方を渡しましょう。

> ファイル保存と組み合わせる具体例は[C01. レスポンスボディを取得する / ファイルに保存する](../c01-get-response-body)も参照してください。
