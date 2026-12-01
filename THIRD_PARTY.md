# Dependencies

The generated Roc ABI in `native/roc_platform_abi.zig` comes from roc-lang/roc at revision `ee835686f9eae076bee7422c26e7cf8deb20aa0e`. Its copyright and UPL 1.0 terms are in [licenses/roc.txt](licenses/roc.txt).

[The source lock](vendor/sources.json) records the version, archive URL and SHA-256 for each native dependency. Source preparation retains each upstream source tree and its license notices.

The typed event source, URL, multipart form and list splitting modules (`Sse.roc`, `Url.roc`, `MultipartFormData.roc`, `SplitList.roc`) are adapted from [basic-webserver at 02929fa](https://github.com/roc-lang/basic-webserver/blob/02929fa1bd41494e90960cdff0fa5bc46410e555/platform/Sse.roc). Its UPL notice is in [licenses/basic-webserver.txt](licenses/basic-webserver.txt).
