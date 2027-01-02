# DKTP native test harness

The harness checks how two paired DKTP endpoints establish a channel, transfer data and change keys. It creates disposable credentials and local TCP sockets for the live groups. A successful executable reports nine passing groups and returns zero.

| Purpose | Source and record |
|---|---|
| Understand the current tests | [Harness](../../../../Tests/dktptest.c), [receive worker bridge](../../../../Tests/dktptest_client.c) and [test guide](../../../../Tests/README.md) |
| Inspect the audited regression | [Ten executable results in four jobs](../Results/README.md#audited-revision) |
| Reconstruct the historical Linux matrix | [Original suite](https://github.com/QRCS-CORP/DKTP/blob/9586b3a37c9040e015f8496d38576f38588ac9d6/Tests/dktptest.c), [build definition](https://github.com/QRCS-CORP/DKTP/blob/9586b3a37c9040e015f8496d38576f38588ac9d6/Tests/CMakeLists.txt) and [252 individual results](../Results/README.md#archived-linux-matrix) |

The bridge supplies connected sockets directly to the native workers. The separate [public listener and reconnect exercise](../Runners/README.md#independent-process-check) has no runtime verdict.
