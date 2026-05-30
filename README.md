# tcpgecko

A lightweight, thread-safe Rust client implementation of the TCP Gecko protocol, allowing you to interact remotely with a TCP Gecko server running on a console.

## Features

* **Thread-safe Design:** Uses internal `Mutex` synchronization so you can share a single client across multiple threads.
* **Strongly-typed Memory Operations:** Easily read and write primitive types (`u8`, `u16`, `u32`, `f32`, `f64`) with safe byte-order handling.
* **Remote Procedure Calls (RPC):** Dynamically locate symbols and execute functions in the console's memory space.
* **Safety Checks:** Built-in address range validation to prevent invalid memory operations before making a network request.

---

## Usage Example

The following example demonstrates how to create an instance, connect, perform common operations, and safely disconnect.

```rust
use tcpgecko::{TcpGecko, GeckoError};

fn main() -> Result<(), GeckoError> {
    // 1. Create a new instance
    let tcp = TcpGecko::new();

    // 2. Connect to the server
    let ip = "192.168.0.7";
    let port = 7331;
    tcp.connect(ip, port)?;
    println!("Connected to {}", tcp.get_ip_address()?);

    // 3. Strongly-typed Memory Operations
    // Read a 32-bit unsigned integer from a specific memory address (around 0x12000000)
    let val: u32 = tcp.read_mem(0x12000000)?;
    println!("Value at 0x12000000: {:#X}", val);

    // Write a value back into memory (supports u8, u16, u32, f32, f64 out of the box)
    tcp.write_mem(0x12000000, 0x12345678u32)?;
    tcp.write_mem(0x12000004, 3.14f32)?;

    // 4. Remote Account Utilities
    // Retrieves the active user's account ID string via System RPC
    match tcp.get_account_id() {
        Ok(account_id) => println!("Active Account ID: {}", account_id),
        Err(e) => eprintln!("Failed to get account ID: {}", e),
    }

    // 5. Disconnect
    // Note: Disconnection happens automatically when `tcp` goes out of scope via Drop.
    tcp.disconnect();
    
    Ok(())
}