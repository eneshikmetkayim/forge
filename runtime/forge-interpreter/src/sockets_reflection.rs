//! Loopback TCP networking (`TcpListener`, `TcpClient`, `NetworkStream` blocking & async
//! actions) and `ECMA-335` `CustomAttribute` instantiation pipeline for `forge-interpreter`
//! (`Phase 18A`).

use std::collections::VecDeque;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::Arc;

use forge_corelib::{
    NetworkStreamReadOp, connect_validated_loopback_tcp, write_bytes_to_local_stream,
};
use forge_eh::{BuiltInExceptionKind, allocate_exception};
use forge_foundation::{ForgeError, Result};
use forge_gc::{
    ArrayElementKind, EncodingKind, GcRef, HeapObject, ManagedValue, SpanBacking, TaskState, TypeId,
};
use forge_metadata::{ElementType, MethodSig};
use forge_reflection::{CustomAttributeValue, ReflectedCustomAttribute};
use forge_threading::ManagedThreadId;

use super::{
    BlockingAction, CallFrame, StepExec, StepOutcome, ThreadRunner, current_frame_mut,
    lock_unpoisoned, pop_core_args, pop_core_receiver_and_args,
};
use crate::frame::{CustomAttributeBuildTask, FrameCompletion, PendingAttrStep};
use crate::heap::Value;

fn decode_network_text(encoding: EncodingKind, bytes: &[u8]) -> String {
    match encoding {
        EncodingKind::Utf8 => String::from_utf8_lossy(bytes).into_owned(),
        EncodingKind::Ascii => bytes
            .iter()
            .map(|&b| if b < 0x80 { char::from(b) } else { '?' })
            .collect(),
    }
}

fn read_exact_tcp(stream: &TcpStream, count: usize) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = vec![0u8; count];
    let mut read_total = 0usize;
    while read_total < count {
        match (&*stream).read(&mut buf[read_total..]) {
            Ok(0) => return Ok(None),
            Ok(n) => read_total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(Some(buf))
}

fn read_7bit_uint_tcp(
    stream: &TcpStream,
) -> core::result::Result<u32, (BuiltInExceptionKind, Option<String>)> {
    let mut result: u32 = 0;
    let mut shift: u32 = 0;
    loop {
        if shift == 35 {
            return Err((
                BuiltInExceptionKind::FormatException,
                Some(String::from(
                    "Too many bytes in what should have been a 7-bit encoded Int32.",
                )),
            ));
        }
        let mut b = [0u8; 1];
        let n = loop {
            match (&*stream).read(&mut b) {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    return Err((BuiltInExceptionKind::IoException, Some(e.to_string())));
                }
            }
        };
        if n == 0 {
            return Err((BuiltInExceptionKind::EndOfStreamException, None));
        }
        result |= u32::from(b[0] & 0x7F) << shift;
        if (b[0] & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

impl<'a, 'scope, 'env> ThreadRunner<'a, 'scope, 'env>
where
    'a: 'scope + 'env,
{
    /// Executes blocking `TcpListener.AcceptTcpClient()` OUTSIDE the Level 1 lock.
    pub(super) fn perform_tcp_accept(&mut self, listener_id: u64) -> Result<()> {
        let Some(listener) = self.threads.get_tcp_listener(listener_id) else {
            return self.throw_builtin_under_lock(
                BuiltInExceptionKind::SocketException,
                Some("TcpListener is not active."),
            );
        };
        match self.run_parked(&[], || listener.accept()) {
            Ok((stream, _peer)) => {
                let stream_id = self.threads.register_tcp_stream(stream);
                let mut state = lock_unpoisoned(&self.shared);
                let client_ref = state.heap.alloc_tcp_client(Some(stream_id))?;
                current_frame_mut(&mut self.call_stack)?.push(Value::ObjectRef(client_ref))
            }
            Err(err) => self.throw_builtin_under_lock(
                BuiltInExceptionKind::SocketException,
                Some(&err.to_string()),
            ),
        }
    }

    /// Executes blocking `TcpClient..ctor(host, port)` / `TcpClient.Connect(...)` OUTSIDE
    /// the Level 1 lock, enforcing the shared loopback-only destination policy and single-shot
    /// DNS resolution before attempting any OS socket connection.
    pub(super) fn perform_tcp_connect(
        &mut self,
        client_ref: Option<GcRef>,
        host: &str,
        port: u16,
    ) -> Result<()> {
        let mut park_roots = Vec::new();
        if let Some(cr) = client_ref {
            park_roots.push(cr);
        }
        match self.run_parked(&park_roots, || {
            connect_validated_loopback_tcp(host, port, None)
        }) {
            Ok(stream) => {
                let stream_id = self.threads.register_tcp_stream(stream);
                let mut state = lock_unpoisoned(&self.shared);
                if let Some(cr) = client_ref {
                    if let HeapObject::TcpClient {
                        stream_id: slot, ..
                    } = state.heap.get_mut(cr)?
                    {
                        *slot = Some(stream_id);
                    }
                    Ok(())
                } else {
                    let cr = state.heap.alloc_tcp_client(Some(stream_id))?;
                    current_frame_mut(&mut self.call_stack)?.push(Value::ObjectRef(cr))
                }
            }
            Err(err) => {
                self.throw_builtin_under_lock(BuiltInExceptionKind::SocketException, Some(&err))
            }
        }
    }

    /// Executes blocking `NetworkStream` / `BinaryWriter` / `StreamWriter` write OUTSIDE
    /// the Level 1 lock.
    pub(super) fn perform_network_write(
        &mut self,
        stream_id: u64,
        data: &[u8],
        close_stream_id: Option<u64>,
    ) -> Result<()> {
        let Some(tcp) = self.threads.get_tcp_stream(stream_id) else {
            if let Some(cid) = close_stream_id {
                self.threads.close_tcp_stream(cid);
            }
            return self.throw_builtin_under_lock(
                BuiltInExceptionKind::ObjectDisposedException,
                Some("Cannot access a closed NetworkStream."),
            );
        };
        let write_res = self.run_parked(&[], || (&*tcp).write_all(data));
        if let Some(cid) = close_stream_id {
            self.threads.close_tcp_stream(cid);
        }
        match write_res {
            Ok(()) => Ok(()),
            Err(err) => self.throw_builtin_under_lock(
                BuiltInExceptionKind::IoException,
                Some(&err.to_string()),
            ),
        }
    }

    /// Executes blocking `NetworkStream` / `BinaryReader` / `StreamReader` read OUTSIDE
    /// the Level 1 lock.
    #[allow(clippy::too_many_lines, clippy::needless_pass_by_value)]
    pub(super) fn perform_network_read(
        &mut self,
        stream_id: u64,
        op: NetworkStreamReadOp,
    ) -> Result<()> {
        let Some(tcp) = self.threads.get_tcp_stream(stream_id) else {
            return self.throw_builtin_under_lock(
                BuiltInExceptionKind::ObjectDisposedException,
                Some("Cannot access a closed NetworkStream."),
            );
        };

        match op {
            NetworkStreamReadOp::IntoArray {
                arr_ref,
                offset,
                count,
            } => {
                let mut buf = vec![0u8; count];
                let res = self.run_parked(&[arr_ref], || {
                    loop {
                        match (&*tcp).read(&mut buf) {
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                            other => break other,
                        }
                    }
                });
                match res {
                    Ok(n) => {
                        let mut state = lock_unpoisoned(&self.shared);
                        for (i, &b) in buf[..n].iter().enumerate() {
                            state.heap.set_array_element(
                                arr_ref,
                                offset + i,
                                ManagedValue::I32(i32::from(b)),
                            )?;
                        }
                        let n_i32 = i32::try_from(n).unwrap_or(i32::MAX);
                        current_frame_mut(&mut self.call_stack)?.push(Value::I32(n_i32))
                    }
                    Err(err) => self.throw_builtin_under_lock(
                        BuiltInExceptionKind::IoException,
                        Some(&err.to_string()),
                    ),
                }
            }
            NetworkStreamReadOp::IntoSpan {
                backing,
                offset,
                length,
            } => {
                let mut buf = vec![0u8; length];
                let mut park_roots = Vec::new();
                if let SpanBacking::Array(r) | SpanBacking::String(r) = backing {
                    park_roots.push(r);
                }
                let res = self.run_parked(&park_roots, || {
                    loop {
                        match (&*tcp).read(&mut buf) {
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                            other => break other,
                        }
                    }
                });
                match res {
                    Ok(n) => {
                        let mut state = lock_unpoisoned(&self.shared);
                        if let SpanBacking::Array(arr_ref) = backing {
                            for (i, &b) in buf[..n].iter().enumerate() {
                                state.heap.set_array_element(
                                    arr_ref,
                                    offset + i,
                                    ManagedValue::I32(i32::from(b)),
                                )?;
                            }
                        }
                        let n_i32 = i32::try_from(n).unwrap_or(i32::MAX);
                        current_frame_mut(&mut self.call_stack)?.push(Value::I32(n_i32))
                    }
                    Err(err) => self.throw_builtin_under_lock(
                        BuiltInExceptionKind::IoException,
                        Some(&err.to_string()),
                    ),
                }
            }
            NetworkStreamReadOp::ReadByte => {
                let mut b = [0u8; 1];
                let res = self.run_parked(&[], || {
                    loop {
                        match (&*tcp).read(&mut b) {
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                            other => break other,
                        }
                    }
                });
                match res {
                    Ok(0) => current_frame_mut(&mut self.call_stack)?.push(Value::I32(-1)),
                    Ok(_) => {
                        current_frame_mut(&mut self.call_stack)?.push(Value::I32(i32::from(b[0])))
                    }
                    Err(err) => self.throw_builtin_under_lock(
                        BuiltInExceptionKind::IoException,
                        Some(&err.to_string()),
                    ),
                }
            }
            NetworkStreamReadOp::BinaryFixed(kind) => {
                match self.run_parked(&[], || read_exact_tcp(&tcp, kind.byte_len())) {
                    Ok(Some(bytes)) => {
                        let val = Value::from_core_value(kind.decode(&bytes));
                        current_frame_mut(&mut self.call_stack)?.push(val)
                    }
                    Ok(None) => self
                        .throw_builtin_under_lock(BuiltInExceptionKind::EndOfStreamException, None),
                    Err(err) => self.throw_builtin_under_lock(
                        BuiltInExceptionKind::IoException,
                        Some(&err.to_string()),
                    ),
                }
            }
            NetworkStreamReadOp::BinaryBytes { count } => {
                let res = self.run_parked(&[], || {
                    let mut out = Vec::with_capacity(count.min(65_536));
                    let mut tmp = vec![0u8; count.min(8192)];
                    while out.len() < count {
                        let want = (count - out.len()).min(tmp.len());
                        match (&*tcp).read(&mut tmp[..want]) {
                            Ok(0) => break,
                            Ok(n) => out.extend_from_slice(&tmp[..n]),
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                            Err(err) => return Err(err),
                        }
                    }
                    Ok(out)
                });
                let out = match res {
                    Ok(v) => v,
                    Err(err) => {
                        return self.throw_builtin_under_lock(
                            BuiltInExceptionKind::IoException,
                            Some(&err.to_string()),
                        );
                    }
                };
                let mut state = lock_unpoisoned(&self.shared);
                let arr = state.heap.alloc_array_with_storage(
                    ArrayElementKind::U8,
                    forge_gc::ArrayStorage::U8(out),
                )?;
                current_frame_mut(&mut self.call_stack)?.push(Value::ObjectRef(arr))
            }
            NetworkStreamReadOp::BinaryString { encoding } => {
                match self.run_parked(&[], || read_7bit_uint_tcp(&tcp)) {
                    Ok(len_u32) => {
                        if len_u32.cast_signed() < 0 {
                            return self.throw_builtin_under_lock(
                                BuiltInExceptionKind::IoException,
                                Some("BinaryReader encountered an invalid string length."),
                            );
                        }
                        match self.run_parked(&[], || read_exact_tcp(&tcp, len_u32 as usize)) {
                            Ok(Some(raw)) => {
                                let text = decode_network_text(encoding, &raw);
                                let mut state = lock_unpoisoned(&self.shared);
                                let s_ref = state.heap.alloc_string(text)?;
                                current_frame_mut(&mut self.call_stack)?
                                    .push(Value::ObjectRef(s_ref))
                            }
                            Ok(None) => self.throw_builtin_under_lock(
                                BuiltInExceptionKind::EndOfStreamException,
                                None,
                            ),
                            Err(err) => self.throw_builtin_under_lock(
                                BuiltInExceptionKind::IoException,
                                Some(&err.to_string()),
                            ),
                        }
                    }
                    Err((kind, msg)) => self.throw_builtin_under_lock(kind, msg.as_deref()),
                }
            }
            NetworkStreamReadOp::CopyTo { dest_stream } => {
                let mut data = Vec::new();
                if let Err(err) = self.run_parked(&[dest_stream], || (&*tcp).read_to_end(&mut data))
                {
                    return self.throw_builtin_under_lock(
                        BuiltInExceptionKind::IoException,
                        Some(&err.to_string()),
                    );
                }
                let dest_net_id = {
                    let state = lock_unpoisoned(&self.shared);
                    match state.heap.get(dest_stream)? {
                        HeapObject::NetworkStream {
                            stream_id: dst_sid,
                            closed: false,
                        } => Some(*dst_sid),
                        _ => None,
                    }
                };
                if let Some(dst_sid) = dest_net_id {
                    return self.perform_network_write(dst_sid, &data, None);
                }
                let mut state = lock_unpoisoned(&self.shared);
                let mut exec = StepExec::new(
                    self.pes,
                    self.metadatas,
                    self.config,
                    &mut state,
                    &self.monitors,
                    &self.thread_ids,
                    &self.threads,
                    self.thread_id,
                    &mut self.unwind_stack,
                    &mut self.pending_constrained,
                    &mut self.unhandled_exception,
                    None,
                );
                let outcome = exec.run_corelib(&mut self.call_stack, |ctx| {
                    write_bytes_to_local_stream(ctx, dest_stream, &data)
                })?;
                let _ = exec.apply_corelib_outcome(&mut self.call_stack, outcome)?;
                Ok(())
            }
            NetworkStreamReadOp::StreamReaderLine { sr_ref, encoding } => {
                let res = self.run_parked(&[sr_ref], || {
                    let mut line_bytes = Vec::new();
                    let mut got_any = false;
                    let mut b = [0u8; 1];
                    loop {
                        match (&*tcp).read(&mut b) {
                            Ok(0) => break,
                            Ok(_) => {
                                got_any = true;
                                if b[0] == b'\n' {
                                    if line_bytes.last() == Some(&b'\r') {
                                        line_bytes.pop();
                                    }
                                    break;
                                }
                                line_bytes.push(b[0]);
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                            Err(err) => return Err(err),
                        }
                    }
                    Ok((got_any, line_bytes))
                });
                let (got_any, line_bytes) = match res {
                    Ok(v) => v,
                    Err(err) => {
                        return self.throw_builtin_under_lock(
                            BuiltInExceptionKind::IoException,
                            Some(&err.to_string()),
                        );
                    }
                };
                if !got_any {
                    return current_frame_mut(&mut self.call_stack)?.push(Value::Null);
                }
                let text = decode_network_text(encoding, &line_bytes);
                let mut state = lock_unpoisoned(&self.shared);
                let s_ref = state.heap.alloc_string(text)?;
                current_frame_mut(&mut self.call_stack)?.push(Value::ObjectRef(s_ref))
            }
            NetworkStreamReadOp::StreamReaderToEnd { sr_ref, encoding } => {
                let mut data = Vec::new();
                if let Err(err) = self.run_parked(&[sr_ref], || (&*tcp).read_to_end(&mut data)) {
                    return self.throw_builtin_under_lock(
                        BuiltInExceptionKind::IoException,
                        Some(&err.to_string()),
                    );
                }
                let slice = if encoding == EncodingKind::Utf8
                    && data.len() >= 3
                    && data[0] == 0xEF
                    && data[1] == 0xBB
                    && data[2] == 0xBF
                {
                    &data[3..]
                } else {
                    data.as_slice()
                };
                let text = decode_network_text(encoding, slice);
                let mut state = lock_unpoisoned(&self.shared);
                let s_ref = state.heap.alloc_string(text)?;
                current_frame_mut(&mut self.call_stack)?.push(Value::ObjectRef(s_ref))
            }
        }
    }

    pub(super) fn throw_builtin_under_lock(
        &mut self,
        kind: BuiltInExceptionKind,
        message: Option<&str>,
    ) -> Result<()> {
        let mut state = lock_unpoisoned(&self.shared);
        let mut exec = StepExec::new(
            self.pes,
            self.metadatas,
            self.config,
            &mut state,
            &self.monitors,
            &self.thread_ids,
            &self.threads,
            self.thread_id,
            &mut self.unwind_stack,
            &mut self.pending_constrained,
            &mut self.unhandled_exception,
            None,
        );
        exec.throw_builtin_with_message(&mut self.call_stack, kind, message)
    }

    /// Spawns a background OS thread executing `TcpListener.AcceptTcpClientAsync()`.
    pub(super) fn spawn_tcp_accept_async(
        &self,
        worker_tid: ManagedThreadId,
        listener_id: u64,
        task_ref: GcRef,
    ) {
        let pes = self.pes;
        let metadatas = self.metadatas;
        let config = self.config;
        let shared = Arc::clone(&self.shared);
        let monitors = self.monitors.clone();
        let thread_ids = Arc::clone(&self.thread_ids);
        let threads = Arc::clone(&self.threads);
        let scope = self.scope;

        self.scope.spawn(move || {
            let accept_res = threads
                .get_tcp_listener(listener_id)
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NotConnected,
                        "TcpListener is not active.",
                    )
                })
                .and_then(|l| l.accept());

            let conts_to_spawn = {
                let mut guard = lock_unpoisoned(&shared);
                let state = &mut *guard;
                match accept_res {
                    Ok((stream, _)) => {
                        let sid = threads.register_tcp_stream(stream);
                        if let Ok(client_ref) = state.heap.alloc_tcp_client(Some(sid)) {
                            let _ = state
                                .heap
                                .complete_task(task_ref, ManagedValue::Object(client_ref));
                        }
                    }
                    Err(err) => {
                        if let Ok(ex_ref) = allocate_exception(
                            &mut state.heap,
                            &state.types,
                            TypeId::SOCKET_EXCEPTION,
                            Some(&err.to_string()),
                        ) {
                            let _ = state.heap.fault_task(task_ref, ex_ref);
                        }
                    }
                }
                let pending = state
                    .settle_task_and_collect_continuations(task_ref, &threads, None)
                    .unwrap_or_default();
                let mut spawned = Vec::with_capacity(pending.len());
                for cont in pending {
                    if let Ok(tid) = thread_ids.allocate() {
                        state.active_worker_threads = state.active_worker_threads.saturating_add(1);
                        state
                            .pinned_worker_roots
                            .insert(tid, vec![cont.state_machine]);
                        spawned.push((tid, cont));
                    }
                }
                state.pinned_worker_roots.remove(&worker_tid);
                state.active_worker_threads = state.active_worker_threads.saturating_sub(1);
                spawned
            };

            if !conts_to_spawn.is_empty() {
                let spawner = ThreadRunner::new(
                    pes, metadatas, config, shared, monitors, thread_ids, threads, scope,
                    worker_tid,
                );
                spawner.spawn_continuations(conts_to_spawn);
            }
        });
    }

    /// Spawns a background OS thread executing `TcpClient.ConnectAsync(...)`.
    pub(super) fn spawn_tcp_connect_async(
        &self,
        worker_tid: ManagedThreadId,
        client_ref: GcRef,
        host: String,
        port: u16,
        task_ref: GcRef,
    ) {
        let pes = self.pes;
        let metadatas = self.metadatas;
        let config = self.config;
        let shared = Arc::clone(&self.shared);
        let monitors = self.monitors.clone();
        let thread_ids = Arc::clone(&self.thread_ids);
        let threads = Arc::clone(&self.threads);
        let scope = self.scope;

        self.scope.spawn(move || {
            let connect_res = connect_validated_loopback_tcp(&host, port, None);
            let conts_to_spawn = {
                let mut guard = lock_unpoisoned(&shared);
                let state = &mut *guard;
                match connect_res {
                    Ok(stream) => {
                        let sid = threads.register_tcp_stream(stream);
                        if let Ok(HeapObject::TcpClient { stream_id, .. }) =
                            state.heap.get_mut(client_ref)
                        {
                            *stream_id = Some(sid);
                        }
                        let _ = state.heap.complete_task(task_ref, ManagedValue::Null);
                    }
                    Err(err) => {
                        if let Ok(ex_ref) = allocate_exception(
                            &mut state.heap,
                            &state.types,
                            TypeId::SOCKET_EXCEPTION,
                            Some(&err),
                        ) {
                            let _ = state.heap.fault_task(task_ref, ex_ref);
                        }
                    }
                }
                let pending = state
                    .settle_task_and_collect_continuations(task_ref, &threads, None)
                    .unwrap_or_default();
                let mut spawned = Vec::with_capacity(pending.len());
                for cont in pending {
                    if let Ok(tid) = thread_ids.allocate() {
                        state.active_worker_threads = state.active_worker_threads.saturating_add(1);
                        state
                            .pinned_worker_roots
                            .insert(tid, vec![cont.state_machine]);
                        spawned.push((tid, cont));
                    }
                }
                state.pinned_worker_roots.remove(&worker_tid);
                state.active_worker_threads = state.active_worker_threads.saturating_sub(1);
                spawned
            };

            if !conts_to_spawn.is_empty() {
                let spawner = ThreadRunner::new(
                    pes, metadatas, config, shared, monitors, thread_ids, threads, scope,
                    worker_tid,
                );
                spawner.spawn_continuations(conts_to_spawn);
            }
        });
    }
}

impl StepExec<'_, '_> {
    /// Dispatches `new TcpListener(...)` and `new TcpClient(...)`.
    pub(super) fn try_dispatch_tcp_newobj(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        namespace: &str,
        type_name: &str,
        sig: &MethodSig,
        _offset: usize,
    ) -> Result<bool> {
        if namespace != "System.Net.Sockets" {
            return Ok(false);
        }
        match (type_name, sig.params.as_slice()) {
            ("TcpListener", [ElementType::Class(_), ElementType::I4]) => {
                let args = pop_core_args(call_stack, 2)?;
                let Some(ip_ref) = args[0].as_gc_ref() else {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentNullException,
                        Some("Value cannot be null. (Parameter 'localaddr')"),
                    )?;
                    return Ok(true);
                };
                let port = args[1].expect_i32("TcpListener..ctor(IPAddress, int)")?;
                let Ok(port_u16) = u16::try_from(port) else {
                    self.throw_builtin(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    )?;
                    return Ok(true);
                };
                let HeapObject::IpAddress { addr } = *self.state.heap.get(ip_ref)? else {
                    return Err(ForgeError::runtime(506, "expected System.Net.IPAddress"));
                };
                self.maybe_collect_garbage(call_stack, &[ip_ref])?;
                let l_ref = self.state.heap.alloc_tcp_listener(addr, port_u16)?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(l_ref))?;
                Ok(true)
            }
            ("TcpListener", [ElementType::Class(_)]) => {
                let args = pop_core_args(call_stack, 1)?;
                let Some(ep_ref) = args[0].as_gc_ref() else {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentNullException,
                        Some("Value cannot be null. (Parameter 'localEP')"),
                    )?;
                    return Ok(true);
                };
                let HeapObject::IpEndPoint {
                    address: addr_ref,
                    port,
                } = *self.state.heap.get(ep_ref)?
                else {
                    return Err(ForgeError::runtime(506, "expected System.Net.IPEndPoint"));
                };
                let HeapObject::IpAddress { addr } = *self.state.heap.get(addr_ref)? else {
                    return Err(ForgeError::runtime(506, "expected System.Net.IPAddress"));
                };
                let Ok(port_u16) = u16::try_from(port) else {
                    self.throw_builtin(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    )?;
                    return Ok(true);
                };
                self.maybe_collect_garbage(call_stack, &[ep_ref])?;
                let l_ref = self.state.heap.alloc_tcp_listener(addr, port_u16)?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(l_ref))?;
                Ok(true)
            }
            ("TcpClient", []) => {
                self.maybe_collect_garbage(call_stack, &[])?;
                let c_ref = self.state.heap.alloc_tcp_client(None)?;
                current_frame_mut(call_stack)?.push(Value::ObjectRef(c_ref))?;
                Ok(true)
            }
            ("TcpClient", [ElementType::String, ElementType::I4]) => {
                let args = pop_core_args(call_stack, 2)?;
                let Some(host_ref) = args[0].as_gc_ref() else {
                    self.throw_builtin_with_message(
                        call_stack,
                        BuiltInExceptionKind::ArgumentNullException,
                        Some("Value cannot be null. (Parameter 'hostname')"),
                    )?;
                    return Ok(true);
                };
                let port = args[1].expect_i32("TcpClient..ctor(string, int)")?;
                let Ok(port_u16) = u16::try_from(port) else {
                    self.throw_builtin(
                        call_stack,
                        BuiltInExceptionKind::ArgumentOutOfRangeException,
                    )?;
                    return Ok(true);
                };
                let host = self.state.heap.get_string(host_ref)?.to_owned();
                self.pending_step_override = Some(StepOutcome::Block(BlockingAction::TcpConnect {
                    client_ref: None,
                    host,
                    port: port_u16,
                }));
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Dispatches instance methods on `TcpListener` and `TcpClient`.
    #[allow(clippy::too_many_lines)]
    pub(super) fn try_dispatch_tcp_instance(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        namespace: &str,
        type_name: &str,
        method_name: &str,
        sig: &MethodSig,
        _offset: usize,
    ) -> Result<bool> {
        if namespace != "System.Net.Sockets" || !matches!(type_name, "TcpListener" | "TcpClient") {
            return Ok(false);
        }
        let (recv, args) = pop_core_receiver_and_args(call_stack, sig.params.len())?;
        let Some(recv_ref) = recv.as_gc_ref() else {
            self.throw_builtin(call_stack, BuiltInExceptionKind::NullReferenceException)?;
            return Ok(true);
        };

        if type_name == "TcpListener" {
            match (method_name, sig.params.as_slice()) {
                ("Start", [] | [ElementType::I4]) => {
                    let HeapObject::TcpListener {
                        bind_ip,
                        bound_port,
                        started,
                        disposed,
                        ..
                    } = *self.state.heap.get(recv_ref)?
                    else {
                        return Err(ForgeError::runtime(
                            506,
                            "expected System.Net.Sockets.TcpListener",
                        ));
                    };
                    if disposed {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ObjectDisposedException,
                        )?;
                        return Ok(true);
                    }
                    if started {
                        return Ok(true);
                    }
                    match TcpListener::bind((bind_ip, bound_port)) {
                        Ok(listener) => {
                            let actual_port =
                                listener.local_addr().map_or(bound_port, |addr| addr.port());
                            let lid = self.threads.register_tcp_listener(listener);
                            if let HeapObject::TcpListener {
                                listener_id,
                                bound_port: bp,
                                started: st,
                                ..
                            } = self.state.heap.get_mut(recv_ref)?
                            {
                                *listener_id = Some(lid);
                                *bp = actual_port;
                                *st = true;
                            }
                            Ok(true)
                        }
                        Err(err) => {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::SocketException,
                                Some(&err.to_string()),
                            )?;
                            Ok(true)
                        }
                    }
                }
                ("Stop" | "Dispose", []) => {
                    let lid_opt = match self.state.heap.get_mut(recv_ref)? {
                        HeapObject::TcpListener {
                            listener_id,
                            started,
                            disposed,
                            ..
                        } => {
                            *started = false;
                            if method_name == "Dispose" {
                                *disposed = true;
                            }
                            listener_id.take()
                        }
                        _ => {
                            return Err(ForgeError::runtime(
                                506,
                                "expected System.Net.Sockets.TcpListener",
                            ));
                        }
                    };
                    if let Some(lid) = lid_opt {
                        self.threads.close_tcp_listener(lid);
                    }
                    Ok(true)
                }
                ("get_LocalEndpoint", []) => {
                    let HeapObject::TcpListener {
                        bind_ip,
                        bound_port,
                        ..
                    } = *self.state.heap.get(recv_ref)?
                    else {
                        return Err(ForgeError::runtime(
                            506,
                            "expected System.Net.Sockets.TcpListener",
                        ));
                    };
                    self.maybe_collect_garbage(call_stack, &[recv_ref])?;
                    let ip_ref = self.state.heap.alloc_ip_address(bind_ip)?;
                    let ep_ref = self
                        .state
                        .heap
                        .alloc_ip_endpoint(ip_ref, i32::from(bound_port))?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(ep_ref))?;
                    Ok(true)
                }
                ("AcceptTcpClient", []) => {
                    let listener_id = match *self.state.heap.get(recv_ref)? {
                        HeapObject::TcpListener {
                            listener_id: Some(lid),
                            started: true,
                            ..
                        } => lid,
                        HeapObject::TcpListener { .. } => {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::InvalidOperationException,
                                Some("Not listening. You must call the Start() method before calling this method."),
                            )?;
                            return Ok(true);
                        }
                        _ => {
                            return Err(ForgeError::runtime(
                                506,
                                "expected System.Net.Sockets.TcpListener",
                            ));
                        }
                    };
                    self.pending_step_override =
                        Some(StepOutcome::Block(BlockingAction::TcpAccept {
                            listener_id,
                        }));
                    Ok(true)
                }
                ("AcceptTcpClientAsync", [] | [_]) => {
                    let listener_id = match *self.state.heap.get(recv_ref)? {
                        HeapObject::TcpListener {
                            listener_id: Some(lid),
                            started: true,
                            ..
                        } => lid,
                        HeapObject::TcpListener { .. } => {
                            self.throw_builtin_with_message(
                                call_stack,
                                BuiltInExceptionKind::InvalidOperationException,
                                Some("Not listening. You must call the Start() method before calling this method."),
                            )?;
                            return Ok(true);
                        }
                        _ => {
                            return Err(ForgeError::runtime(
                                506,
                                "expected System.Net.Sockets.TcpListener",
                            ));
                        }
                    };
                    let closed_task_ty = self
                        .state
                        .types
                        .instantiate_generic_type_by_id_in_assemblies(
                            TypeId::TASK_OF_T,
                            vec![ElementType::Object],
                            self.metadatas,
                        )?;
                    self.maybe_collect_garbage(call_stack, &[recv_ref])?;
                    let task_ref = self.state.heap.alloc_task(
                        closed_task_ty,
                        TaskState::Pending,
                        ManagedValue::Null,
                        None,
                    )?;
                    let worker_tid = self.thread_ids.allocate()?;
                    self.threads.register_task(task_ref);
                    self.state.active_worker_threads =
                        self.state.active_worker_threads.saturating_add(1);
                    self.state
                        .pinned_worker_roots
                        .insert(worker_tid, vec![recv_ref, task_ref]);
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
                    self.pending_step_override = Some(StepOutcome::SpawnTcpAcceptAsync {
                        worker_tid,
                        listener_id,
                        task_ref,
                    });
                    Ok(true)
                }
                _ => Ok(false),
            }
        } else {
            // TcpClient
            match (method_name, sig.params.as_slice()) {
                ("get_Connected", []) => {
                    let connected = match *self.state.heap.get(recv_ref)? {
                        HeapObject::TcpClient {
                            stream_id,
                            disposed,
                        } => stream_id.is_some() && !disposed,
                        _ => {
                            return Err(ForgeError::runtime(
                                506,
                                "expected System.Net.Sockets.TcpClient",
                            ));
                        }
                    };
                    current_frame_mut(call_stack)?.push(Value::I32(i32::from(connected)))?;
                    Ok(true)
                }
                ("GetStream", []) => {
                    let HeapObject::TcpClient {
                        stream_id,
                        disposed,
                    } = *self.state.heap.get(recv_ref)?
                    else {
                        return Err(ForgeError::runtime(
                            506,
                            "expected System.Net.Sockets.TcpClient",
                        ));
                    };
                    if disposed {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ObjectDisposedException,
                        )?;
                        return Ok(true);
                    }
                    let Some(sid) = stream_id else {
                        self.throw_builtin_with_message(
                            call_stack,
                            BuiltInExceptionKind::InvalidOperationException,
                            Some("The operation is not allowed on non-connected sockets."),
                        )?;
                        return Ok(true);
                    };
                    self.maybe_collect_garbage(call_stack, &[recv_ref])?;
                    let ns_ref = self.state.heap.alloc_network_stream(sid)?;
                    current_frame_mut(call_stack)?.push(Value::ObjectRef(ns_ref))?;
                    Ok(true)
                }
                ("Close" | "Dispose", []) => {
                    let sid_opt = match self.state.heap.get_mut(recv_ref)? {
                        HeapObject::TcpClient {
                            stream_id,
                            disposed,
                        } => {
                            *disposed = true;
                            stream_id.take()
                        }
                        _ => {
                            return Err(ForgeError::runtime(
                                506,
                                "expected System.Net.Sockets.TcpClient",
                            ));
                        }
                    };
                    if let Some(sid) = sid_opt {
                        self.threads.close_tcp_stream(sid);
                    }
                    Ok(true)
                }
                ("Connect", [ElementType::String, ElementType::I4]) => {
                    let Some(host_ref) = args[0].as_gc_ref() else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                        )?;
                        return Ok(true);
                    };
                    let port = args[1].expect_i32("TcpClient.Connect(string, int)")?;
                    let Ok(port_u16) = u16::try_from(port) else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        )?;
                        return Ok(true);
                    };
                    let host = self.state.heap.get_string(host_ref)?.to_owned();
                    self.pending_step_override =
                        Some(StepOutcome::Block(BlockingAction::TcpConnect {
                            client_ref: Some(recv_ref),
                            host,
                            port: port_u16,
                        }));
                    Ok(true)
                }
                ("Connect", [ElementType::Class(_), ElementType::I4]) => {
                    let Some(ip_ref) = args[0].as_gc_ref() else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                        )?;
                        return Ok(true);
                    };
                    let port = args[1].expect_i32("TcpClient.Connect(IPAddress, int)")?;
                    let Ok(port_u16) = u16::try_from(port) else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        )?;
                        return Ok(true);
                    };
                    let HeapObject::IpAddress { addr } = *self.state.heap.get(ip_ref)? else {
                        return Err(ForgeError::runtime(506, "expected System.Net.IPAddress"));
                    };
                    self.pending_step_override =
                        Some(StepOutcome::Block(BlockingAction::TcpConnect {
                            client_ref: Some(recv_ref),
                            host: addr.to_string(),
                            port: port_u16,
                        }));
                    Ok(true)
                }
                ("Connect", [ElementType::Class(_)]) => {
                    let Some(ep_ref) = args[0].as_gc_ref() else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                        )?;
                        return Ok(true);
                    };
                    let HeapObject::IpEndPoint {
                        address: addr_ref,
                        port,
                    } = *self.state.heap.get(ep_ref)?
                    else {
                        return Err(ForgeError::runtime(506, "expected System.Net.IPEndPoint"));
                    };
                    let HeapObject::IpAddress { addr } = *self.state.heap.get(addr_ref)? else {
                        return Err(ForgeError::runtime(506, "expected System.Net.IPAddress"));
                    };
                    let Ok(port_u16) = u16::try_from(port) else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        )?;
                        return Ok(true);
                    };
                    self.pending_step_override =
                        Some(StepOutcome::Block(BlockingAction::TcpConnect {
                            client_ref: Some(recv_ref),
                            host: addr.to_string(),
                            port: port_u16,
                        }));
                    Ok(true)
                }
                ("ConnectAsync", [ElementType::String, ElementType::I4]) => {
                    let Some(host_ref) = args[0].as_gc_ref() else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                        )?;
                        return Ok(true);
                    };
                    let port = args[1].expect_i32("TcpClient.ConnectAsync(string, int)")?;
                    let Ok(port_u16) = u16::try_from(port) else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        )?;
                        return Ok(true);
                    };
                    let host = self.state.heap.get_string(host_ref)?.to_owned();
                    self.start_tcp_connect_async(call_stack, recv_ref, host, port_u16)?;
                    Ok(true)
                }
                ("ConnectAsync", [ElementType::Class(_), ElementType::I4]) => {
                    let Some(ip_ref) = args[0].as_gc_ref() else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                        )?;
                        return Ok(true);
                    };
                    let port = args[1].expect_i32("TcpClient.ConnectAsync(IPAddress, int)")?;
                    let Ok(port_u16) = u16::try_from(port) else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        )?;
                        return Ok(true);
                    };
                    let HeapObject::IpAddress { addr } = *self.state.heap.get(ip_ref)? else {
                        return Err(ForgeError::runtime(506, "expected System.Net.IPAddress"));
                    };
                    self.start_tcp_connect_async(call_stack, recv_ref, addr.to_string(), port_u16)?;
                    Ok(true)
                }
                ("ConnectAsync", [ElementType::Class(_)]) => {
                    let Some(ep_ref) = args[0].as_gc_ref() else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ArgumentNullException,
                        )?;
                        return Ok(true);
                    };
                    let HeapObject::IpEndPoint {
                        address: addr_ref,
                        port,
                    } = *self.state.heap.get(ep_ref)?
                    else {
                        return Err(ForgeError::runtime(506, "expected System.Net.IPEndPoint"));
                    };
                    let HeapObject::IpAddress { addr } = *self.state.heap.get(addr_ref)? else {
                        return Err(ForgeError::runtime(506, "expected System.Net.IPAddress"));
                    };
                    let Ok(port_u16) = u16::try_from(port) else {
                        self.throw_builtin(
                            call_stack,
                            BuiltInExceptionKind::ArgumentOutOfRangeException,
                        )?;
                        return Ok(true);
                    };
                    self.start_tcp_connect_async(call_stack, recv_ref, addr.to_string(), port_u16)?;
                    Ok(true)
                }
                _ => Ok(false),
            }
        }
    }

    fn start_tcp_connect_async(
        &mut self,
        call_stack: &mut [CallFrame],
        client_ref: GcRef,
        host: String,
        port: u16,
    ) -> Result<()> {
        self.maybe_collect_garbage(call_stack, &[client_ref])?;
        let task_ref = self.state.heap.alloc_task(
            TypeId::TASK,
            TaskState::Pending,
            ManagedValue::Null,
            None,
        )?;
        let worker_tid = self.thread_ids.allocate()?;
        self.threads.register_task(task_ref);
        self.state.active_worker_threads = self.state.active_worker_threads.saturating_add(1);
        self.state
            .pinned_worker_roots
            .insert(worker_tid, vec![client_ref, task_ref]);
        current_frame_mut(call_stack)?.push(Value::ObjectRef(task_ref))?;
        self.pending_step_override = Some(StepOutcome::SpawnTcpConnectAsync {
            worker_tid,
            client_ref,
            host,
            port,
            task_ref,
        });
        Ok(())
    }

    /// Converts a decoded [`CustomAttributeValue`] into a live managed [`Value`] on the heap.
    #[allow(clippy::too_many_lines)]
    fn materialize_custom_attr_value(
        &mut self,
        call_stack: &[CallFrame],
        val: &CustomAttributeValue,
        expected_ty: Option<&ElementType>,
        extra_roots: &[GcRef],
    ) -> Result<Value> {
        let raw = match val {
            CustomAttributeValue::Null
            | CustomAttributeValue::String(None)
            | CustomAttributeValue::TypeName(None)
            | CustomAttributeValue::Array(None) => Value::Null,
            CustomAttributeValue::Bool(b) => Value::I32(i32::from(*b)),
            CustomAttributeValue::Char(c) => Value::I32(i32::from(*c)),
            CustomAttributeValue::I8(v) => Value::I32(i32::from(*v)),
            CustomAttributeValue::U8(v) => Value::I32(i32::from(*v)),
            CustomAttributeValue::I16(v) => Value::I32(i32::from(*v)),
            CustomAttributeValue::U16(v) => Value::I32(i32::from(*v)),
            CustomAttributeValue::I32(v) => Value::I32(*v),
            CustomAttributeValue::U32(v) => Value::I32(v.cast_signed()),
            CustomAttributeValue::I64(v) => Value::I64(*v),
            CustomAttributeValue::U64(v) => Value::I64(v.cast_signed()),
            CustomAttributeValue::F32(bits) => Value::F32(*bits),
            CustomAttributeValue::F64(bits) => Value::F64(*bits),
            CustomAttributeValue::String(Some(s)) => {
                self.maybe_collect_garbage(call_stack, extra_roots)?;
                let r = self.state.heap.alloc_string(s.clone())?;
                Value::ObjectRef(r)
            }
            CustomAttributeValue::TypeName(Some(name)) => {
                let stripped = name.split(',').next().unwrap_or(name).trim();
                let tid = self
                    .state
                    .types
                    .find_by_full_name(stripped)
                    .map_or(TypeId::OBJECT, |d| d.id);
                let rt_ref = self.intern_runtime_type_ref(call_stack, tid)?;
                Value::ObjectRef(rt_ref)
            }
            CustomAttributeValue::Enum { raw_value, .. } => match expected_ty {
                Some(ElementType::I8 | ElementType::U8) => Value::I64(*raw_value),
                _ =>
                {
                    #[allow(clippy::cast_possible_truncation)]
                    Value::I32(*raw_value as i32)
                }
            },
            CustomAttributeValue::Array(Some(elems)) => {
                let elem_kind = match expected_ty {
                    Some(ElementType::SzArray(inner)) => match inner.as_ref() {
                        ElementType::Boolean => ArrayElementKind::Bool,
                        ElementType::U1 => ArrayElementKind::U8,
                        ElementType::I8 | ElementType::U8 => ArrayElementKind::I64,
                        ElementType::R4 => ArrayElementKind::F32,
                        ElementType::R8 => ArrayElementKind::F64,
                        ElementType::String => ArrayElementKind::String,
                        ElementType::I1
                        | ElementType::I2
                        | ElementType::U2
                        | ElementType::I4
                        | ElementType::U4
                        | ElementType::Char => ArrayElementKind::I32,
                        _ => ArrayElementKind::Object(TypeId::OBJECT),
                    },
                    _ => ArrayElementKind::Object(TypeId::OBJECT),
                };
                let mut managed_elems = Vec::with_capacity(elems.len());
                let mut roots = extra_roots.to_vec();
                for e in elems {
                    let mv_val = self.materialize_custom_attr_value(call_stack, e, None, &roots)?;
                    if let Value::ObjectRef(r) = mv_val {
                        roots.push(r);
                    }
                    let mv = match mv_val {
                        Value::I32(v) => ManagedValue::I32(v),
                        Value::I64(v) => ManagedValue::I64(v),
                        Value::F32(b) => ManagedValue::F32(b),
                        Value::F64(b) => ManagedValue::F64(b),
                        Value::ObjectRef(r) => ManagedValue::Object(r),
                        _ => ManagedValue::Null,
                    };
                    managed_elems.push(mv);
                }
                self.maybe_collect_garbage(call_stack, &roots)?;
                let arr = self
                    .state
                    .heap
                    .alloc_array_with_elements(elem_kind, managed_elems)?;
                Value::ObjectRef(arr)
            }
        };

        // Box primitive values when target parameter/property is `System.Object`.
        if matches!(expected_ty, Some(ElementType::Object)) {
            let box_info = match val {
                CustomAttributeValue::Bool(b) => Some((TypeId::BOOLEAN, ManagedValue::Bool(*b))),
                CustomAttributeValue::Char(c) => {
                    Some((TypeId::CHAR, ManagedValue::I32(i32::from(*c))))
                }
                CustomAttributeValue::I8(v) => {
                    Some((TypeId::SBYTE, ManagedValue::I32(i32::from(*v))))
                }
                CustomAttributeValue::U8(v) => {
                    Some((TypeId::BYTE, ManagedValue::I32(i32::from(*v))))
                }
                CustomAttributeValue::I16(v) => {
                    Some((TypeId::INT16, ManagedValue::I32(i32::from(*v))))
                }
                CustomAttributeValue::U16(v) => {
                    Some((TypeId::UINT16, ManagedValue::I32(i32::from(*v))))
                }
                CustomAttributeValue::I32(v) => Some((TypeId::INT32, ManagedValue::I32(*v))),
                CustomAttributeValue::U32(v) => {
                    Some((TypeId::UINT32, ManagedValue::I32(v.cast_signed())))
                }
                CustomAttributeValue::I64(v) => Some((TypeId::INT64, ManagedValue::I64(*v))),
                CustomAttributeValue::U64(v) => {
                    Some((TypeId::UINT64, ManagedValue::I64(v.cast_signed())))
                }
                CustomAttributeValue::F32(b) => Some((TypeId::SINGLE, ManagedValue::F32(*b))),
                CustomAttributeValue::F64(b) => Some((TypeId::DOUBLE, ManagedValue::F64(*b))),
                CustomAttributeValue::Enum { raw_value, .. } =>
                {
                    #[allow(clippy::cast_possible_truncation)]
                    Some((TypeId::INT32, ManagedValue::I32(*raw_value as i32)))
                }
                _ => None,
            };
            if let Some((bt, mv)) = box_info {
                self.maybe_collect_garbage(call_stack, extra_roots)?;
                let boxed = self.state.heap.alloc_boxed(bt, mv)?;
                return Ok(Value::ObjectRef(boxed));
            }
        }

        Ok(raw)
    }

    /// Starts the multi-step `ECMA-335` custom attribute construction pipeline.
    pub(super) fn start_custom_attribute_build(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        attributes: Vec<ReflectedCustomAttribute>,
    ) -> Result<()> {
        let mut task = CustomAttributeBuildTask {
            results: Vec::with_capacity(attributes.len()),
            pending_steps: VecDeque::new(),
        };

        for attr in attributes {
            let (Some(attr_tid), Some(ctor_tok)) = (attr.attribute_type_id, attr.ctor_token) else {
                continue;
            };
            let mut roots = Vec::new();
            task.collect_roots(&mut roots);
            self.maybe_collect_garbage(call_stack, &roots)?;
            let fields = self.state.types.default_instance_fields(attr_tid)?;
            let instance = self.state.heap.alloc_instance(attr_tid, fields)?;
            task.results.push(ManagedValue::Object(instance));

            let param_types: Vec<ElementType> = self
                .state
                .types
                .method_descriptor(ctor_tok)
                .map_or_default(|d| d.signature.params.clone());

            let mut ctor_args = Vec::with_capacity(attr.fixed_args.len());
            for (idx, fixed) in attr.fixed_args.iter().enumerate() {
                let mut cur_roots = Vec::new();
                task.collect_roots(&mut cur_roots);
                for a in &ctor_args {
                    if let Value::ObjectRef(r) = *a {
                        cur_roots.push(r);
                    }
                }
                let expected = param_types.get(idx);
                let val =
                    self.materialize_custom_attr_value(call_stack, fixed, expected, &cur_roots)?;
                ctor_args.push(val);
            }
            task.pending_steps.push_back(PendingAttrStep::InvokeCtor {
                instance,
                ctor_token: ctor_tok,
                args: ctor_args,
            });

            for named in &attr.named_args {
                let mut cur_roots = Vec::new();
                task.collect_roots(&mut cur_roots);
                if named.is_property {
                    let setter_info = self
                        .state
                        .reflection
                        .find_property(attr_tid, &named.name, &self.state.types)
                        .and_then(|p| p.setter_token)
                        .and_then(|tok| {
                            self.state
                                .types
                                .method_descriptor(tok)
                                .and_then(|d| d.signature.params.last().cloned())
                                .map(|ty| (tok, ty))
                        });
                    if let Some((setter_token, param_ty)) = setter_info {
                        let val = self.materialize_custom_attr_value(
                            call_stack,
                            &named.value,
                            Some(&param_ty),
                            &cur_roots,
                        )?;
                        task.pending_steps.push_back(PendingAttrStep::InvokeSetter {
                            instance,
                            setter_token,
                            value: val,
                        });
                    }
                } else {
                    let field_info = self
                        .state
                        .reflection
                        .find_field(attr_tid, &named.name, &self.state.types)
                        .filter(|f| !f.is_static)
                        .and_then(|f| {
                            self.state
                                .types
                                .get(f.declaring_type)
                                .ok()
                                .and_then(|d| d.instance_fields.get(f.slot))
                                .map(|fd| (f.slot, fd.field_type.clone()))
                        });
                    if let Some((slot, field_ty)) = field_info {
                        let val = self.materialize_custom_attr_value(
                            call_stack,
                            &named.value,
                            Some(&field_ty),
                            &cur_roots,
                        )?;
                        let mv = val.into_managed(&field_ty)?;
                        task.pending_steps.push_back(PendingAttrStep::SetField {
                            instance,
                            slot,
                            value: mv,
                        });
                    }
                }
            }
        }

        let _ = self.advance_custom_attribute_build(call_stack, task)?;
        Ok(())
    }

    /// Drives the next queued step in a [`CustomAttributeBuildTask`] until either a CIL
    /// frame is pushed or the final `object[]` array is pushed onto the caller's stack.
    pub(super) fn advance_custom_attribute_build(
        &mut self,
        call_stack: &mut Vec<CallFrame>,
        mut task: CustomAttributeBuildTask,
    ) -> Result<StepOutcome> {
        while let Some(step) = task.pending_steps.pop_front() {
            match step {
                PendingAttrStep::SetField {
                    instance,
                    slot,
                    value,
                } => {
                    self.state.heap.set_field(instance, slot, value)?;
                }
                PendingAttrStep::InvokeCtor {
                    instance,
                    ctor_token,
                    args,
                } => {
                    let mut final_args = Vec::with_capacity(args.len() + 1);
                    final_args.push(Value::ObjectRef(instance));
                    final_args.extend(args);
                    let frame = self
                        .prepare_frame_with_generics(
                            ctor_token,
                            final_args,
                            Vec::new(),
                            Vec::new(),
                        )?
                        .with_completion(FrameCompletion::CustomAttributeBuild(Box::new(task)));
                    call_stack.push(frame);
                    return Ok(StepOutcome::Continue);
                }
                PendingAttrStep::InvokeSetter {
                    instance,
                    setter_token,
                    value,
                } => {
                    let frame = self
                        .prepare_frame_with_generics(
                            setter_token,
                            vec![Value::ObjectRef(instance), value],
                            Vec::new(),
                            Vec::new(),
                        )?
                        .with_completion(FrameCompletion::CustomAttributeBuild(Box::new(task)));
                    call_stack.push(frame);
                    return Ok(StepOutcome::Continue);
                }
            }
        }

        let mut roots = Vec::new();
        task.collect_roots(&mut roots);
        self.maybe_collect_garbage(call_stack, &roots)?;
        let arr_ref = self
            .state
            .heap
            .alloc_array_with_elements(ArrayElementKind::Object(TypeId::OBJECT), task.results)?;
        let ret = Value::ObjectRef(arr_ref);
        if let Some(caller) = call_stack.last_mut() {
            caller.push(ret)?;
            Ok(StepOutcome::Continue)
        } else {
            Ok(StepOutcome::Returned(Some(ret)))
        }
    }
}

/// Maps `System.Net.IPAddress` static field names (`Loopback`, `Any`, `Broadcast`, `None`,
/// `IPv6Loopback`, `IPv6Any`) to their [`IpAddr`] values.
pub(super) fn lookup_ip_address_static_field(field_name: &str) -> Option<IpAddr> {
    match field_name {
        "Loopback" => Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        "Any" => Some(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
        "Broadcast" | "None" => Some(IpAddr::V4(std::net::Ipv4Addr::BROADCAST)),
        "IPv6Loopback" => Some(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
        "IPv6Any" | "IPv6None" => Some(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)),
        _ => None,
    }
}
