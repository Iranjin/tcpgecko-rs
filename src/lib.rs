use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Mutex, MutexGuard};

pub const CODE_HANDLER_ENABLED_ADDRESS: u32 = 0x10014CFC;
pub const CODE_LIST_START_ADDRESS: u32 = 0x01133000;

#[repr(u8)]
#[derive(Debug, Clone, Copy)]
pub enum Command {
    Write8                     = 0x01,
    Write16                    = 0x02,
    Write32                    = 0x03,
    ReadMemory                 = 0x04,
    ReadMemoryKernel           = 0x05,
    ValidateAddressRange       = 0x06,
    MemoryDisassemble          = 0x08,
    ReadMemoryCompressed       = 0x09,
    KernelWrite                = 0x0B,
    KernelRead                 = 0x0C,
    TakeScreenShot             = 0x0D,
    UploadMemory               = 0x41,
    ServerStatus               = 0x50,
    GetDataBufferSize          = 0x51,
    ReadFile                   = 0x52,
    ReadDirectory              = 0x53,
    ReplaceFile                = 0x54,
    GetCodeHandlerAddress      = 0x55,
    ReadThreads                = 0x56,
    AccountIdentifier          = 0x57,
    FollowPointer              = 0x60,
    RemoteProcedureCall        = 0x70,
    GetSymbol                  = 0x71,
    MemorySearch32             = 0x72,
    AdvancedMemorySearch       = 0x73,
    ExecuteAssembly            = 0x81,
    PauseConsole               = 0x82,
    ResumeConsole              = 0x83,
    IsConsolePaused            = 0x84,
    ServerVersion              = 0x99,
    GetOsVersion               = 0x9A,
    SetDataBreakpoint          = 0xA0,
    SetInstructionBreakpoint   = 0xA2,
    ToggleBreakpoint           = 0xA5,
    RemoveAllBreakpoints       = 0xA6,
    PokeRegisters              = 0xA7,
    GetStackTrace              = 0xA8,
    GetEntryPointAddress       = 0xB1,
    RunKernelCopyService       = 0xCD,
    IosuHaxReadFile            = 0xD0,
    GetVersionHash             = 0xE0,
    PersistAssembly            = 0xE1,
    ClearAssembly              = 0xE2,
}

impl From<Command> for u8 {
    fn from(cmd: Command) -> u8 {
        cmd as u8
    }
}

/// Custom error types for TCP Gecko operations.
#[derive(Debug)]
pub enum GeckoError {
    NotConnected,
    Io(io::Error),
    TooManyArgs,
    InvalidRecvSize,
    InvalidPointerRange,
    AllocFailed,
    InvalidMemoryRead,
    Other(String),
}

impl std::fmt::Display for GeckoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GeckoError::NotConnected => write!(f, "Not connected"),
            GeckoError::Io(e) => write!(f, "IO error: {e}"),
            GeckoError::TooManyArgs => write!(f, "Too many arguments (max 8)"),
            GeckoError::InvalidRecvSize => write!(f, "recv_size must be either 4 or 8"),
            GeckoError::InvalidPointerRange => write!(f, "Invalid memory range during pointer traversal"),
            GeckoError::AllocFailed => write!(f, "Failed to allocate memory"),
            GeckoError::InvalidMemoryRead => write!(f, "Failed to read memory"),
            GeckoError::Other(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for GeckoError {}

impl From<io::Error> for GeckoError {
    fn from(e: io::Error) -> Self {
        GeckoError::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, GeckoError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessType {
    Read,
    Write,
}

#[inline]
fn write_u32_be(buf: &mut [u8], offset: usize, v: u32) {
    buf[offset..offset + 4].copy_from_slice(&v.to_be_bytes());
}
#[inline]
fn write_u16_be(buf: &mut [u8], offset: usize, v: u16) {
    buf[offset..offset + 2].copy_from_slice(&v.to_be_bytes());
}
#[inline]
fn read_u32_be(buf: &[u8]) -> u32 {
    u32::from_be_bytes(buf[0..4].try_into().unwrap())
}
#[inline]
fn read_u64_be(buf: &[u8]) -> u64 {
    u64::from_be_bytes(buf[0..8].try_into().unwrap())
}

/// A trait for types that can be read from the target console's memory.
pub trait ReadMem: Sized {
    /// Reads a value of type `Self` from the specified memory address.
    fn read_mem(tcp: &TcpGecko, address: u32) -> Result<Self>;
}

impl ReadMem for u8 {
    fn read_mem(tcp: &TcpGecko, address: u32) -> Result<Self> {
        let data = tcp.read_memory(address, 1)?;
        Ok(data[0])
    }
}

impl ReadMem for u16 {
    fn read_mem(tcp: &TcpGecko, address: u32) -> Result<Self> {
        let data = tcp.read_memory(address, 2)?;
        Ok(u16::from_be_bytes(data[0..2].try_into().unwrap()))
    }
}

impl ReadMem for u32 {
    fn read_mem(tcp: &TcpGecko, address: u32) -> Result<Self> {
        let data = tcp.read_memory(address, 4)?;
        Ok(read_u32_be(&data))
    }
}

/// A trait for types that can be written to the target console's memory.
pub trait WriteMem: Sized {
    /// Writes a value of type `Self` to the specified memory address.
    fn write_mem(tcp: &TcpGecko, address: u32, value: Self) -> Result<()>;
}

impl WriteMem for u8 {
    fn write_mem(tcp: &TcpGecko, address: u32, value: Self) -> Result<()> {
        let mut guard = tcp.lock()?;
        let stream = guard.as_mut().unwrap();

        TcpGecko::send_command(stream, Command::Write8)?;

        let mut req = [0u8; 8];
        write_u32_be(&mut req, 0, address);
        req[7] = value;
        stream.write_all(&req)?;
        Ok(())
    }
}

impl WriteMem for u16 {
    fn write_mem(tcp: &TcpGecko, address: u32, value: Self) -> Result<()> {
        let mut guard = tcp.lock()?;
        let stream = guard.as_mut().unwrap();

        TcpGecko::send_command(stream, Command::Write16)?;

        let mut req = [0u8; 8];
        write_u32_be(&mut req, 0, address);
        write_u16_be(&mut req, 6, value);
        stream.write_all(&req)?;
        Ok(())
    }
}

impl WriteMem for u32 {
    fn write_mem(tcp: &TcpGecko, address: u32, value: Self) -> Result<()> {
        let mut guard = tcp.lock()?;
        let stream = guard.as_mut().unwrap();

        TcpGecko::send_command(stream, Command::Write32)?;

        let mut req = [0u8; 8];
        write_u32_be(&mut req, 0, address);
        write_u32_be(&mut req, 4, value);
        stream.write_all(&req)?;
        Ok(())
    }
}

impl WriteMem for f32 {
    fn write_mem(tcp: &TcpGecko, address: u32, value: Self) -> Result<()> {
        tcp.write_mem(address, value.to_bits())
    }
}

impl WriteMem for f64 {
    fn write_mem(tcp: &TcpGecko, address: u32, value: Self) -> Result<()> {
        let bits = value.to_bits();
        let high = (bits >> 32) as u32;
        let low  = (bits & 0xFFFF_FFFF) as u32;
        tcp.write_mem(address, high)?;
        tcp.write_mem(address + 4, low)
    }
}

/// A client interface for interacting with a TCP Gecko server on a remote console.
pub struct TcpGecko {
    inner: Mutex<Option<TcpStream>>,
    ip_address: Mutex<String>,
}

impl TcpGecko {
    /// Creates a new, unconnected `TcpGecko` instance.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(None),
            ip_address: Mutex::new(String::new()),
        }
    }

    /// Establishes a TCP connection to the TCP Gecko server.
    ///
    /// # Errors
    ///
    /// Returns `GeckoError::Io` if the network connection fails or the address cannot be resolved.
    pub fn connect(&self, ip_address: &str, port: u16) -> Result<()> {
        let addr = format!("{ip_address}:{port}");
        let addrs: Vec<_> = addr
            .to_socket_addrs()
            .map_err(GeckoError::Io)?
            .collect();

        let stream = TcpStream::connect(addrs.as_slice())?;
        stream.set_nodelay(true)?;

        *self.inner.lock().unwrap() = Some(stream);
        *self.ip_address.lock().unwrap() = ip_address.to_owned();
        Ok(())
    }

    /// Disconnects from the TCP Gecko server.
    pub fn disconnect(&self) {
        *self.inner.lock().unwrap() = None;
    }

    /// Checks whether the client is currently connected to a server.
    pub fn is_connected(&self) -> bool {
        self.inner.lock().unwrap().is_some()
    }

    /// Returns the IP address of the connected server.
    ///
    /// # Errors
    ///
    /// Returns `GeckoError::NotConnected` if there is no active connection.
    pub fn get_ip_address(&self) -> Result<String> {
        if !self.is_connected() {
            return Err(GeckoError::NotConnected);
        }
        Ok(self.ip_address.lock().unwrap().clone())
    }

    fn lock(&self) -> Result<MutexGuard<'_, Option<TcpStream>>> {
        let guard = self.inner.lock().unwrap();
        if guard.is_none() {
            return Err(GeckoError::NotConnected);
        }
        Ok(guard)
    }

    fn send_command(stream: &mut TcpStream, cmd: Command) -> io::Result<()> {
        stream.write_all(&[cmd as u8])
    }

    fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> io::Result<()> {
        stream.read_exact(buf)
    }

    /// Reads a strongly-typed value from the target memory.
    ///
    /// The target type `T` must implement the `ReadMem` trait.
    ///
    /// # Errors
    ///
    /// Returns `GeckoError::NotConnected` if the client is offline, or `GeckoError::Io` if a network error occurs.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use tcpgecko::TcpGecko;
    /// # let tcp = TcpGecko::new();
    /// let val: u32 = tcp.read_mem(0x10000000)?;
    /// # Ok::<(), tcpgecko::GeckoError>(())
    /// ```
    pub fn read_mem<T: ReadMem>(&self, address: u32) -> Result<T> {
        T::read_mem(self, address)
    }

    /// Writes a strongly-typed value to the target memory.
    ///
    /// The value type `T` must implement the `WriteMem` trait.
    ///
    /// # Errors
    ///
    /// Returns `GeckoError::NotConnected` if the client is offline, or `GeckoError::Io` if a network error occurs.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use tcpgecko::TcpGecko;
    /// # let tcp = TcpGecko::new();
    /// tcp.write_mem(0x10000000, 0x12345678u32)?;
    /// tcp.write_mem(0x10000004, 3.14f32)?;
    /// # Ok::<(), tcpgecko::GeckoError>(())
    /// ```
    pub fn write_mem<T: WriteMem>(&self, address: u32, value: T) -> Result<()> {
        T::write_mem(self, address, value)
    }

    /// Reads a raw block of memory from the target console.
    ///
    /// # Errors
    ///
    /// Returns an error if the network communication fails.
    pub fn read_memory(&self, address: u32, length: u32) -> Result<Vec<u8>> {
        let mut guard = self.lock()?;
        let stream = guard.as_mut().unwrap();

        Self::send_command(stream, Command::ReadMemory)?;

        let mut req = [0u8; 8];
        write_u32_be(&mut req, 0, address);
        write_u32_be(&mut req, 4, address.wrapping_add(length));
        stream.write_all(&req)?;

        let mut status = [0u8; 1];
        Self::read_exact(stream, &mut status)?;

        let mut result = vec![0u8; length as usize];
        if status[0] == 0xbd {
            Self::read_exact(stream, &mut result)?;
        }

        Ok(result)
    }

    /// Uploads a raw byte slice into the target console's memory.
    ///
    /// # Errors
    ///
    /// Returns an error if the connection is closed or a network error occurs.
    pub fn upload_memory(&self, address: u32, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }

        let mut guard = self.lock()?;
        let stream = guard.as_mut().unwrap();

        Self::send_command(stream, Command::UploadMemory)?;

        let mut req = [0u8; 8];
        write_u32_be(&mut req, 0, address);
        write_u32_be(&mut req, 4, address.wrapping_add(data.len() as u32));
        stream.write_all(&req)?;
        stream.write_all(data)?;
        Ok(())
    }

    /// Fills a block of memory with zeros.
    pub fn clear_memory(&self, address: u32, length: u32) -> Result<()> {
        let zeros = vec![0u8; length as usize];
        self.upload_memory(address, &zeros)
    }

    /// Writes an ASCII/UTF-8 string to the target memory.
    pub fn write_str(&self, address: u32, s: &str, null_terminated: bool) -> Result<()> {
        let mut data = s.as_bytes().to_vec();
        if null_terminated {
            data.push(0x00);
        }
        self.upload_memory(address, &data)
    }

    /// Writes a UTF-16 string (wide string) to the target memory.
    pub fn write_wstr(&self, address: u32, s: &[u16], null_terminated: bool) -> Result<()> {
        let mut data = Vec::with_capacity(s.len() * 2 + 2);
        for &ch in s {
            data.extend_from_slice(&ch.to_be_bytes());
        }
        if null_terminated {
            data.push(0x00);
            data.push(0x00);
        }
        self.upload_memory(address, &data)
    }

    /// Traverses a pointer chain with given offsets to find the final resolved address.
    ///
    /// # Errors
    ///
    /// Returns `GeckoError::InvalidPointerRange` or `GeckoError::InvalidMemoryRead` if
    /// a read during traversal goes out of boundaries.
    pub fn follow_pointer(
        &self,
        base_address: u32,
        offsets: &[i32],
        use_memory_read: bool,
    ) -> Result<u32> {
        if use_memory_read {
            let mut address = base_address;
            for &offset in offsets {
                if !Self::valid_range(address, 4) {
                    return Err(GeckoError::InvalidPointerRange);
                }
                let data = self.read_memory(address, 4)?;
                if data.len() != 4 {
                    return Err(GeckoError::InvalidMemoryRead);
                }
                let ptr = read_u32_be(&data);
                address = ptr.wrapping_add_signed(offset);
            }
            Ok(address)
        } else {
            let mut guard = self.lock()?;
            let stream = guard.as_mut().unwrap();

            Self::send_command(stream, Command::FollowPointer)?;

            let mut req = [0u8; 8];
            write_u32_be(&mut req, 0, base_address);
            write_u32_be(&mut req, 4, offsets.len() as u32);
            stream.write_all(&req)?;

            if !offsets.is_empty() {
                let mut off_bytes = Vec::with_capacity(offsets.len() * 4);
                for &o in offsets {
                    off_bytes.extend_from_slice(&(o as u32).to_be_bytes());
                }
                stream.write_all(&off_bytes)?;
            }

            let mut resp = [0u8; 4];
            Self::read_exact(stream, &mut resp)?;
            Ok(read_u32_be(&resp))
        }
    }

    /// Clears the cheat code list area in the console memory.
    pub fn clear_code_list(&self) -> Result<()> {
        self.clear_memory(CODE_LIST_START_ADDRESS, 0xA640)
    }

    /// Uploads a cheat code list binary to the console memory.
    pub fn upload_code_list(&self, data: &[u8]) -> Result<()> {
        self.clear_code_list()?;
        self.upload_memory(CODE_LIST_START_ADDRESS, data)
    }

    /// Enables or disables the remote code handler.
    pub fn enable_code_handler(&self, enabled: bool) -> Result<()> {
        self.write_mem(CODE_HANDLER_ENABLED_ADDRESS, enabled as u8)
    }

    /// Checks if the remote code handler is currently enabled.
    pub fn is_code_handler_enabled(&self) -> Result<bool> {
        let data = self.read_memory(CODE_HANDLER_ENABLED_ADDRESS, 4)?;
        Ok(data[3] != 0)
    }

    /// Pings the server to verify if it is alive.
    pub fn check_server_status(&self) -> Result<bool> {
        let mut guard = self.lock()?;
        let stream = guard.as_mut().unwrap();

        Self::send_command(stream, Command::ServerStatus)?;
        let mut resp = [0u8; 1];
        match Self::read_exact(stream, &mut resp) {
            Ok(_) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    /// Validates if the given memory range can be accessed remotely.
    pub fn check_remote_access(&self, start: u32, length: u32) -> Result<bool> {
        let mut guard = self.lock()?;
        let stream = guard.as_mut().unwrap();

        Self::send_command(stream, Command::ValidateAddressRange)?;

        let mut range = [0u8; 8];
        write_u32_be(&mut range, 0, start);
        write_u32_be(&mut range, 4, start.wrapping_add(length));
        stream.write_all(&range)?;

        let mut result = [0u8; 1];
        Self::read_exact(stream, &mut result)?;
        Ok(result[0] != 0)
    }

    /// Gets the buffer size of the remote TCP Gecko server data handler.
    pub fn get_data_buffer_size(&self) -> Result<usize> {
        let mut guard = self.lock()?;
        let stream = guard.as_mut().unwrap();

        Self::send_command(stream, Command::GetDataBufferSize)?;

        let mut resp = [0u8; 4];
        Self::read_exact(stream, &mut resp)?;
        Ok(read_u32_be(&resp) as usize)
    }

    /// Retrieves the memory address of an exported symbol from an RPL module.
    pub fn get_symbol(&self, rplname: &str, symname: &str, data_flag: u8) -> Result<u32> {
        let mut guard = self.lock()?;
        let stream = guard.as_mut().unwrap();

        Self::send_command(stream, Command::GetSymbol)?;

        let rplname_offset: u32 = 8;
        let symname_offset: u32 = 8 + rplname.len() as u32 + 1;

        let mut request: Vec<u8> = Vec::new();
        request.extend_from_slice(&rplname_offset.to_be_bytes());
        request.extend_from_slice(&symname_offset.to_be_bytes());
        request.extend_from_slice(rplname.as_bytes());
        request.push(0x00);
        request.extend_from_slice(symname.as_bytes());
        request.push(0x00);

        let length = request.len() as u8;
        stream.write_all(&[length])?;
        stream.write_all(&request)?;
        stream.write_all(&[data_flag])?;

        let mut addr_buf = [0u8; 4];
        Self::read_exact(stream, &mut addr_buf)?;
        Ok(read_u32_be(&addr_buf))
    }

    /// Invokes a remote procedure call (RPC) on the target console.
    pub fn call(&self, address: u32, args: &[u32], recv_size: usize) -> Result<u64> {
        if args.len() > 8 {
            return Err(GeckoError::TooManyArgs);
        }
        if recv_size != 4 && recv_size != 8 {
            return Err(GeckoError::InvalidRecvSize);
        }

        let mut guard = self.lock()?;
        let stream = guard.as_mut().unwrap();

        let mut padded = [0u32; 8];
        padded[..args.len()].copy_from_slice(args);

        Self::send_command(stream, Command::RemoteProcedureCall)?;

        const REQUEST_SIZE: usize = 4 + 8 * 4;
        let mut req = [0u8; REQUEST_SIZE];
        write_u32_be(&mut req, 0, address);
        for (i, &a) in padded.iter().enumerate() {
            write_u32_be(&mut req, 4 + i * 4, a);
        }
        stream.write_all(&req)?;

        let mut result_buf = [0u8; 8];
        Self::read_exact(stream, &mut result_buf)?;
        let result = read_u64_be(&result_buf);

        Ok(if recv_size == 4 { result >> 32 } else { result })
    }

    /// Allocates memory inside the target console system heap via RPC.
    pub fn malloc(&self, size: u32, alignment: u32) -> Result<u32> {
        let func = self.get_symbol("coreinit.rpl", "OSAllocFromSystem", 0)?;
        let addr = self.call(func, &[size, alignment], 4)? as u32;
        if addr == 0 {
            return Err(GeckoError::AllocFailed);
        }
        Ok(addr)
    }

    /// Frees previously allocated memory in the target console system heap.
    pub fn free(&self, address: u32) -> Result<()> {
        let func = self.get_symbol("coreinit.rpl", "OSFreeToSystem", 0)?;
        self.call(func, &[address], 4)?;
        Ok(())
    }

    /// Updates the game mode description string displayed on the network status.
    pub fn set_game_mode_description(&self, description: &str) -> Result<()> {
        let utf16: Vec<u16> = description.encode_utf16().collect();
        let ptr = self.malloc(utf16.len() as u32 * 2, 4)?;
        self.write_wstr(ptr, &utf16, true)?;
        let func = self.get_symbol(
            "nn_fp.rpl",
            "UpdateGameModeDescription__Q2_2nn2fpFPCw",
            0,
        )?;
        self.call(func, &[ptr], 4)?;
        self.free(ptr)
    }

    /// Shuts down the target console remotely.
    pub fn shutdown(&self) -> Result<()> {
        let func = self.get_symbol("coreinit.rpl", "OSShutdown", 0)?;
        self.call(func, &[], 4)?;
        Ok(())
    }

    /// Reboots the target console.
    pub fn reboot(&self) -> Result<()> {
        let func = self.get_symbol("coreinit.rpl", "OSLaunchTitlel", 0)?;
        self.call(func, &[0xFFFF_FFFF, 0xFFFF_FFFE], 4)?;
        Ok(())
    }

    /// Launches a specific title by its ID on the console.
    pub fn launch_title(&self, title_id: u64) -> Result<()> {
        let upper = (title_id >> 32) as u32;
        let lower = (title_id & 0xFFFF_FFFF) as u32;
        let func = self.get_symbol("sysapp.rpl", "SYSLaunchTitle", 0)?;
        self.call(func, &[upper, lower], 4)?;
        Ok(())
    }

    /// Gets the current running Title ID from the console.
    pub fn get_title_id(&self) -> Result<u64> {
        let func = self.get_symbol("coreinit.rpl", "OSGetTitleID", 0)?;
        self.call(func, &[], 8)
    }

    /// Gets the Principal ID of the active user account.
    pub fn get_principal_id(&self) -> Result<u32> {
        let func = self.get_symbol("nn_act.rpl", "GetPrincipalId__Q2_2nn3actFv", 0)?;
        Ok(self.call(func, &[], 4)? as u32)
    }

    /// Gets the Account ID string of the active user account.
    pub fn get_account_id(&self) -> Result<String> {
        if !self.is_connected() {
            return Err(GeckoError::NotConnected);
        }

        const ACCOUNT_ID_SIZE: u32 = 16;
        const ALIGNMENT: u32 = 4;

        let buf_addr = self.malloc(ACCOUNT_ID_SIZE, ALIGNMENT)?;

        let result = (|| -> Result<String> {
            self.clear_memory(buf_addr, ACCOUNT_ID_SIZE)?;

            let func = self.get_symbol("nn_act.rpl", "GetAccountId__Q2_2nn3actFPc", 0)?;
            self.call(func, &[buf_addr], 4)?;

            let data = self.read_memory(buf_addr, ACCOUNT_ID_SIZE)?;
            let len = data.iter().position(|&b| b == 0).unwrap_or(data.len());
            Ok(String::from_utf8_lossy(&data[..len]).into_owned())
        })();

        self.free(buf_addr)?;
        result
    }

    /// Gets the Mii name of the active user profile.
    pub fn get_mii_name(&self) -> Result<String> {
        if !self.is_connected() {
            return Err(GeckoError::NotConnected);
        }

        const MII_NAME_SIZE: usize = 11;
        const BUFFER_SIZE: u32 = (MII_NAME_SIZE * 2) as u32;
        const ALIGNMENT: u32 = 4;

        let buf_addr = self.malloc(BUFFER_SIZE, ALIGNMENT)?;

        let result = (|| -> Result<String> {
            self.upload_memory(buf_addr, &vec![0u8; BUFFER_SIZE as usize])?;

            let func = self.get_symbol("nn_act.rpl", "GetMiiName__Q2_2nn3actFPw", 0)?;
            self.call(func, &[buf_addr], 4)?;

            let data = self.read_memory(buf_addr, BUFFER_SIZE)?;

            let mut utf16 = Vec::new();
            let mut i = 0;
            while i + 1 < data.len() {
                let ch = u16::from_be_bytes([data[i], data[i + 1]]);
                if ch == 0 { break; }
                utf16.push(ch);
                i += 2;
            }
            String::from_utf16(&utf16).map_err(|e| GeckoError::Other(e.to_string()))
        })();

        self.free(buf_addr)?;
        result
    }

    /// Gets the version string of the remote TCP Gecko server.
    pub fn get_server_version(&self) -> Result<String> {
        let mut guard = self.lock()?;
        let stream = guard.as_mut().unwrap();

        Self::send_command(stream, Command::ServerVersion)?;

        let mut len_buf = [0u8; 4];
        Self::read_exact(stream, &mut len_buf)?;
        let version_length = read_u32_be(&len_buf) as usize;

        let mut version_buf = vec![0u8; version_length];
        Self::read_exact(stream, &mut version_buf)?;
        Ok(String::from_utf8_lossy(&version_buf).into_owned())
    }

    /// Gets the persistent account identifier from the server.
    pub fn get_persistent_id(&self) -> Result<u32> {
        let mut guard = self.lock()?;
        let stream = guard.as_mut().unwrap();

        Self::send_command(stream, Command::AccountIdentifier)?;

        let mut buf = [0u8; 4];
        Self::read_exact(stream, &mut buf)?;
        Ok(read_u32_be(&buf))
    }

    /// Gets the OS Version of the target console.
    pub fn get_os_version(&self) -> Result<u32> {
        let mut guard = self.lock()?;
        let stream = guard.as_mut().unwrap();

        Self::send_command(stream, Command::GetOsVersion)?;

        let mut resp = [0u8; 4];
        Self::read_exact(stream, &mut resp)?;
        Ok(read_u32_be(&resp))
    }

    /// Gets the build version hash from the server.
    pub fn get_version_hash(&self) -> Result<u32> {
        let mut guard = self.lock()?;
        let stream = guard.as_mut().unwrap();

        Self::send_command(stream, Command::GetVersionHash)?;

        let mut resp = [0u8; 4];
        Self::read_exact(stream, &mut resp)?;
        Ok(read_u32_be(&resp))
    }

    /// Gets the entry point address of the code handler.
    pub fn get_code_handler_address(&self) -> Result<u32> {
        let mut guard = self.lock()?;
        let stream = guard.as_mut().unwrap();

        Self::send_command(stream, Command::GetCodeHandlerAddress)?;

        let mut resp = [0u8; 4];
        Self::read_exact(stream, &mut resp)?;
        Ok(read_u32_be(&resp))
    }

    /// Validates if the given address range is within valid physical memory regions.
    pub fn valid_range(address: u32, length: u32) -> bool {
        let end = match address.checked_add(length) {
            Some(e) => e,
            None => return false,
        };

        if 0x0100_0000 <= address && end <= 0x0180_0000 { return true; }
        if 0x0E00_0000 <= address && end <= 0x1000_0000 { return true; }
        if 0x1000_0000 <= address && end <= 0x5000_0000 { return true; }
        if 0xE000_0000 <= address && end <= 0xE400_0000 { return true; }
        if 0xE800_0000 <= address && end <= 0xEA00_0000 { return true; }
        if 0xF400_0000 <= address && end <= 0xF600_0000 { return true; }
        if 0xF600_0000 <= address && end <= 0xF680_0000 { return true; }
        if 0xF800_0000 <= address && end <= 0xFB00_0000 { return true; }
        if 0xFB00_0000 <= address && end <= 0xFB80_0000 { return true; }
        if 0xFFFE_0000 <= address { return true; }
        false
    }

    /// Validates if the given memory range complies with the requested access rules (Read/Write).
    pub fn valid_access(address: u32, length: u32, access: AccessType) -> bool {
        let end = match address.checked_add(length) {
            Some(e) => e,
            None => return false,
        };

        let read_only = access == AccessType::Read;

        if 0x0100_0000 <= address && end <= 0x0180_0000 { return read_only; }
        if 0x0E00_0000 <= address && end <= 0x1000_0000 { return read_only; }
        if 0x1000_0000 <= address && end <= 0x5000_0000 { return true; }
        if 0xE000_0000 <= address && end <= 0xE400_0000 { return read_only; }
        if 0xE800_0000 <= address && end <= 0xEA00_0000 { return read_only; }
        if 0xF400_0000 <= address && end <= 0xF600_0000 { return read_only; }
        if 0xF600_0000 <= address && end <= 0xF680_0000 { return read_only; }
        if 0xF800_0000 <= address && end <= 0xFB00_0000 { return read_only; }
        if 0xFB00_0000 <= address && end <= 0xFB80_0000 { return read_only; }
        if 0xFFFE_0000 <= address { return true; }

        false
    }
}

impl Default for TcpGecko {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for TcpGecko {
    fn drop(&mut self) {
        if self.is_connected() {
            self.disconnect();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_range() {
        assert!(TcpGecko::valid_range(0x1000_0000, 0x1000));
        assert!(!TcpGecko::valid_range(0x0000_0000, 0x1000));
    }
}
