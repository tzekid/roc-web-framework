# Dependencies

The generated Roc ABI in `native/roc_platform_abi.zig` comes from roc-lang/roc at revision `ee835686f9eae076bee7422c26e7cf8deb20aa0e`. Its copyright and UPL 1.0 terms are in [licenses/roc.txt](licenses/roc.txt).

[The source lock](vendor/sources.json) records the version, archive URL and SHA-256 for each native dependency. Source preparation retains each upstream source tree and its license notices.

The typed event source, URL, multipart form and list splitting modules (`Sse.roc`, `Url.roc`, `MultipartFormData.roc`, `SplitList.roc`) are adapted from [basic-webserver at 02929fa](https://github.com/roc-lang/basic-webserver/blob/02929fa1bd41494e90960cdff0fa5bc46410e555/platform/Sse.roc). Its UPL notice is in [licenses/basic-webserver.txt](licenses/basic-webserver.txt).

The ACME order client, CSR/key encoder and DER routines in `native/acme/` derive from [Fourneau at 566c098](https://github.com/Eldhus/fourneau/tree/566c098bb28ff2bd24a45dee594910dcd47cc6c3/src). Its MIT license is in [licenses/fourneau.txt](licenses/fourneau.txt). This host supplies its own libuv challenge listener.

The optional [passkey integration](integrations/passkeys/vendor/UPSTREAM.json) includes passcay and zbor. The vendored source directories retain their licenses and upstream notices. Release SDKs package the base host. Build the optional verifier from source with `./web build --passkeys`.

The compiled host uses Zig's standard library and compiler runtime. The [Zig license](licenses/zig.txt) accompanies the source and SDK notices.
