# 🚀 gRPC-zig

A blazingly fast gRPC client & server implementation in Zig, designed for maximum performance and minimal overhead.

[![License: Unlicense](https://img.shields.io/badge/license-Unlicense-blue.svg)](http://unlicense.org/)
[![Zig](https://img.shields.io/badge/Zig-%23F7A41D.svg?style=flat&logo=zig&logoColor=white)](https://ziglang.org/)
[![HTTP/2](https://img.shields.io/badge/HTTP%2F2-Supported-success)](https://http2.github.io/)

## ⚡️ Features

- 🔥 **Blazingly Fast**: Built from ground up in Zig for maximum performance
- 🔐 **Auth**: Built-in JWT (HS256) authentication; TLS is bring-your-own via the `on_tls_accept` callback (no built-in TLS engine — see [SECURITY.md](SECURITY.md))
- 🗜️ **Compression**: Support for gzip and deflate compression
- 🌊 **Streaming**: Efficient bi-directional streaming
- 💪 **HTTP/2**: Full HTTP/2 support with proper flow control
- 🏥 **Health Checks**: Built-in health checking system
- 🎯 **Zero Dependencies**: Pure Zig implementation
- 🔍 **Type Safety**: Leverages Zig's comptime for compile-time checks

## 🔒 Security posture

grpc-zig is an **experimental v0.1.x library**. Read this before exposing a server:

- **Transport is plaintext h2c by default.** There is no built-in TLS engine,
  ALPN, or certificate handling. Terminate TLS in front (reverse proxy / mTLS
  sidecar) or supply your own via the `on_tls_accept` callback. Tracking: GAP-0009.
- **Authentication is off by default.** Set `server.require_auth = true` and
  provide a strong secret to enforce the JWT (HS256) gate. The server logs a
  warning at start otherwise; set `server.allow_unauthenticated = true` if that
  is intended. An empty secret is an error.
- **Bind address defaults to `127.0.0.1`.** Opt into a public bind explicitly
  with `GrpcServer.initWithBind(..., "0.0.0.0", ...)` or `GRPC_ZIG_BIND_ADDR=0.0.0.0`.
- **Resource limits (defaults):** inbound message 4 MiB (`max_recv_message_bytes`),
  inbound frame 16 KiB, concurrent connections 1024 (`GRPC_ZIG_MAX_CONNS`),
  per-stream flow-credit timeout 30 s (`GRPC_ZIG_FLOW_CREDIT_TIMEOUT_MS`, 0 = off),
  for a whole message, sent by either side, the same plus one second per 64 KiB,
  so a peer that takes less than 64 KiB/s for longer than that is cut off,
  buffered request bytes per connection (`GRPC_ZIG_MAX_CONN_BUFFERED_BYTES`),
  connections per address half of the total (`GRPC_ZIG_MAX_CONNS_PER_ADDR`, 0 = off),
  time limits for handshake 30 s, first call 30 s, idle 60 min, request 60 s
  without progress and 10 min in total (`RECEIVE`), and write 30 s
  (`GRPC_ZIG_{HANDSHAKE,FIRST_CALL,IDLE,REQUEST,RECEIVE,WRITE}_TIMEOUT_MS`, 0 = off).
- **A connection has to be used.** One without a call that passes the auth gate
  (without a gate: that arrives completely) is closed after the first-call
  limit, so open connections when they are needed or raise it. When every
  connection is taken, the one that has been unused for longest makes room.
- **Behind a proxy or NAT** all clients share one address and so its connection
  limit. Raise `GRPC_ZIG_MAX_CONNS_PER_ADDR` there to nearly
  `GRPC_ZIG_MAX_CONNS` and let the proxy limit its clients.
- **Tokens are checked when a call arrives,** at its HEADERS. A call whose
  request takes long to arrive, or that waits for the calls before it, still
  runs if the token expires in the meantime; the receive limit bounds the
  former. Handlers that need more must check for themselves.
- Vulnerability reports: see [SECURITY.md](SECURITY.md).

## 🚀 Quick Start

```zig
const std = @import("std");
const GrpcServer = @import("grpc-server").GrpcServer;

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    // Create and configure server
    var server = try GrpcServer.init(allocator, 50051, "secret-key");
    defer server.deinit();

    // Register handlers
    try server.handlers.append(allocator, .{
        .name = "SayHello",
        .handler_fn = sayHello,
    });

    // Start server
    try server.start();
}

fn sayHello(request: []const u8, allocator: std.mem.Allocator) ![]u8 {
    _ = request;
    return allocator.dupe(u8, "Hello from gRPC-zig!");
}
```

## 📚 Examples

### Basic Server

See [examples/basic_server.zig](examples/basic_server.zig) for a complete example.

```zig
const std = @import("std");
const GrpcServer = @import("grpc-server").GrpcServer;

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var server = try GrpcServer.init(allocator, 50051, "secret-key");
    defer server.deinit();

    try server.start();
}
```

### Basic Client

See [examples/basic_client.zig](examples/basic_client.zig) for a complete example.

```zig
const std = @import("std");
const GrpcClient = @import("grpc-client").GrpcClient;

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var client = try GrpcClient.init(allocator, "localhost", 50051);
    defer client.deinit();

    const response = try client.call("SayHello", "World", .none);
    defer allocator.free(response);

    std.debug.print("Response: {s}\n", .{response});
}
```

### Features

All features are demonstrated in the [examples/](examples/) directory:

- **[Authentication](examples/auth.zig)**: JWT token generation and verification
- **[Compression](examples/compression.zig)**: gzip/deflate support
- **[Streaming](examples/streaming.zig)**: Bi-directional message streaming
- **[Health Checks](examples/health.zig)**: Service health monitoring

## 🔧 Installation

### Option 1: Using zig fetch (Recommended)

1. Add the dependency to your project:

```sh
zig fetch --save git+https://gitlab.com/devnw/zig/grpc-zig#main
```

1. Add to your `build.zig`:

```zig
const grpc_zig_dep = b.dependency("grpc_zig", .{
    .target = target,
    .optimize = optimize,
});

// For server development
exe.root_module.addImport("grpc-server", grpc_zig_dep.module("grpc-server"));

// For client development
exe.root_module.addImport("grpc-client", grpc_zig_dep.module("grpc-client"));
```

1. Import in your code:

```zig
const GrpcServer = @import("grpc-server").GrpcServer;
const GrpcClient = @import("grpc-client").GrpcClient;
```

### Option 2: Manual setup

Clone the repository and add it to your `build.zig.zon`:

```zig
.{
    .name = "my-project",
    .version = "0.1.0",
    .dependencies = .{
        .grpc_zig = .{
            .url = "https://gitlab.com/devnw/zig/grpc-zig/-/archive/main/grpc-zig-main.tar.gz",
            // Replace with actual hash after first fetch
            .hash = "...",
        },
    },
}
```

## 🏃 Performance

Benchmarked against other gRPC implementations (ops/sec, lower is better):

```text
gRPC-zig    │████████░░░░░░░░░░│  2.1ms
gRPC Go     │██████████████░░░░│  3.8ms
gRPC C++    │████████████████░░│  4.2ms
```

### Running Benchmarks

The repository includes a built-in benchmarking tool to measure performance:

```bash
# Build the benchmark tool
zig build

# Run benchmarks with default settings
zig build benchmark

# Run with custom parameters
./zig-out/bin/grpc-benchmark --help
./zig-out/bin/grpc-benchmark --requests 1000 --clients 10 --output json

# Or use the convenient script
./scripts/run_benchmark.sh
```

**Benchmark Options:**

- `--host <host>`: Server host (default: localhost)
- `--port <port>`: Server port (default: 50051)
- `--requests <n>`: Number of requests per client (default: 1000)
- `--clients <n>`: Number of concurrent clients (default: 10)
- `--size <bytes>`: Request payload size (default: 1024)
- `--output <format>`: Output format: text|json (default: text)

**Benchmark Metrics:**

- Latency statistics (min, max, average, P95, P99)
- Throughput (requests per second)
- Error rates and success rates
- Total execution time

The benchmarks automatically run in CI/CD on every pull request and provide performance feedback.

📖 **[Detailed Benchmarking Guide](docs/benchmarking.md)**

## 🧪 Testing

### Unit Tests

Run the unit test suite:

```bash
zig build test
```

The test suite covers:

- Compression algorithms (gzip, deflate, none)
- Benchmark handler functionality
- Core protocol functionality

### Integration Tests

Run integration tests with a Python client validating the Zig server:

```bash
cd integration_test
./run_tests.sh
```

Or manually:

```bash
# Build and start the test server
zig build integration_test
./zig-out/bin/grpc-test-server

# In another terminal, run Python tests
cd integration_test
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 test_client.py
```

The integration tests validate:

- HTTP/2 protocol compliance
- gRPC request/response flow
- Compression functionality
- Health checking
- Authentication integration

📖 **[Integration Test Documentation](integration_test/README.md)**

## 🔭 Observability

`grpc-zig` ships with an opt-in [OpenTelemetry](https://opentelemetry.io/)
seam. The seam is **off by default**: when `-Dwith_otel=false` (the default),
the otel dependency is never resolved, every span call collapses to a
comptime-known no-op, and the produced artifacts contain zero otel symbols
(verified by [`otel/scripts/verify-consumer-noop.sh`](https://gitlab.com/devnw/zig/otel/-/blob/main/scripts/verify-consumer-noop.sh)).

### Enable

```bash
zig build -Dwith_otel=true
```

In your `main()`, hold an `Otel` value at a stable address and publish
its tracer/meter handles to the seam:

```zig
const grpc = @import("grpc");

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}).init;
    defer _ = gpa.deinit();

    var otel = try grpc.observability_init.Otel.init(gpa.allocator(), "my-service");
    defer otel.deinit();
    otel.installGlobals();

    // ... your gRPC server / client code; spans are emitted automatically
}
```

The seam emits one HTTP-shaped span per `GrpcClient.call` and per inbound
server dispatch, keyed by gRPC method path. gRPC status flows into the
span's `http.response.status_code` (0 → 200, non-zero → 500, marking the
span `error`). Exporter defaults follow the
[OTEL spec](https://opentelemetry.io/docs/specs/otel/configuration/sdk-environment-variables/):
OTLP/HTTP to `http://localhost:4318`, parent-based 5% trace sampler. Override
via `OTEL_EXPORTER_OTLP_*`, `OTEL_SERVICE_NAME`, `OTEL_TRACES_SAMPLER`,
etc. Every emit is `catch {}`-discarded — a failing exporter never breaks
gRPC traffic.

For the full integration recipe and rollout invariants, see the
[otel integration guide](https://gitlab.com/devnw/zig/otel/-/blob/main/docs/integration/RECIPE.md).

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request. For major changes, please open an issue first to discuss what you would like to change.

## 📜 License

This project is licensed under the Unlicense - see the [LICENSE](LICENSE) file for details.

## ⭐️ Support

If you find this project useful, please consider giving it a star on GitHub to show your support!

## 🙏 Acknowledgments

- [Spice](https://github.com/judofyr/spice) - For the amazing Protocol Buffers implementation
- [Tonic](https://github.com/hyperium/tonic) - For inspiration on API design
- The Zig community for their invaluable feedback and support

---

Made with ❤️ in Zig
