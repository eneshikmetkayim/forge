//! Core `System.Exception` hierarchy descriptors and managed exception heap helpers.

use forge_cts::{EXCEPTION_MESSAGE_FIELD_SLOT, TypeTable};
use forge_foundation::{ForgeError, Result};
use forge_gc::{GcHeap, GcRef, ManagedValue, TypeId};

/// Built-in core CLR exception types registered in [`TypeTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BuiltInExceptionKind {
    /// `System.Exception`.
    Exception,
    /// `System.SystemException`.
    SystemException,
    /// `System.NullReferenceException`.
    NullReferenceException,
    /// `System.DivideByZeroException`.
    DivideByZeroException,
    /// `System.IndexOutOfRangeException`.
    IndexOutOfRangeException,
    /// `System.InvalidCastException`.
    InvalidCastException,
    /// `System.OverflowException`.
    OverflowException,
    /// `System.ArgumentException`.
    ArgumentException,
    /// `System.ArgumentNullException`.
    ArgumentNullException,
    /// `System.ArgumentOutOfRangeException`.
    ArgumentOutOfRangeException,
    /// `System.Threading.SynchronizationLockException`.
    SynchronizationLockException,
    /// `System.Collections.Generic.KeyNotFoundException`.
    KeyNotFoundException,
    /// `System.IO.IOException`.
    IoException,
    /// `System.IO.FileNotFoundException`.
    FileNotFoundException,
    /// `System.IO.DirectoryNotFoundException`.
    DirectoryNotFoundException,
    /// `System.DllNotFoundException`.
    DllNotFoundException,
    /// `System.EntryPointNotFoundException`.
    EntryPointNotFoundException,
    /// `System.InvalidOperationException`.
    InvalidOperationException,
    /// `System.AggregateException`.
    AggregateException,
    /// `System.Text.Json.JsonException`.
    JsonException,
    /// `System.Net.Http.HttpRequestException`.
    HttpRequestException,
    /// `System.Reflection.TargetInvocationException`.
    TargetInvocationException,
    /// `System.NotSupportedException`.
    NotSupportedException,
    /// `System.FormatException`.
    FormatException,
    /// `System.Text.RegularExpressions.RegexParseException`.
    RegexParseException,
    /// `System.ObjectDisposedException`.
    ObjectDisposedException,
    /// `System.OperationCanceledException`.
    OperationCanceledException,
    /// `System.Threading.Tasks.TaskCanceledException`.
    TaskCanceledException,
    /// `System.Threading.SemaphoreFullException`.
    SemaphoreFullException,
    /// `System.Threading.Channels.ChannelClosedException`.
    ChannelClosedException,
    /// `System.IO.InvalidDataException`.
    InvalidDataException,
    /// `System.UriFormatException`.
    UriFormatException,
    /// `System.IO.EndOfStreamException`.
    EndOfStreamException,
    /// `System.Net.Sockets.SocketException`.
    SocketException,
    /// `System.MissingMethodException`.
    MissingMethodException,
    /// `System.Xml.XmlException`.
    XmlException,
    /// `System.ArithmeticException`.
    ArithmeticException,
    /// `System.Net.WebSockets.WebSocketException`.
    WebSocketException,
    /// `System.OutOfMemoryException`.
    OutOfMemoryException,
    /// `System.Security.Cryptography.CryptographicException`.
    CryptographicException,
    /// `System.Security.Cryptography.AuthenticationTagMismatchException`.
    AuthenticationTagMismatchException,
    /// `System.Threading.LockRecursionException`.
    LockRecursionException,
}

impl BuiltInExceptionKind {
    /// Returns the runtime [`TypeId`] assigned to this built-in exception type.
    pub const fn type_id(self) -> TypeId {
        match self {
            Self::Exception => TypeId::EXCEPTION,
            Self::SystemException => TypeId::SYSTEM_EXCEPTION,
            Self::NullReferenceException => TypeId::NULL_REFERENCE_EXCEPTION,
            Self::DivideByZeroException => TypeId::DIVIDE_BY_ZERO_EXCEPTION,
            Self::IndexOutOfRangeException => TypeId::INDEX_OUT_OF_RANGE_EXCEPTION,
            Self::InvalidCastException => TypeId::INVALID_CAST_EXCEPTION,
            Self::OverflowException => TypeId::OVERFLOW_EXCEPTION,
            Self::ArgumentException => TypeId::ARGUMENT_EXCEPTION,
            Self::ArgumentNullException => TypeId::ARGUMENT_NULL_EXCEPTION,
            Self::ArgumentOutOfRangeException => TypeId::ARGUMENT_OUT_OF_RANGE_EXCEPTION,
            Self::SynchronizationLockException => TypeId::SYNCHRONIZATION_LOCK_EXCEPTION,
            Self::KeyNotFoundException => TypeId::KEY_NOT_FOUND_EXCEPTION,
            Self::IoException => TypeId::IO_EXCEPTION,
            Self::FileNotFoundException => TypeId::FILE_NOT_FOUND_EXCEPTION,
            Self::DirectoryNotFoundException => TypeId::DIRECTORY_NOT_FOUND_EXCEPTION,
            Self::DllNotFoundException => TypeId::DLL_NOT_FOUND_EXCEPTION,
            Self::EntryPointNotFoundException => TypeId::ENTRY_POINT_NOT_FOUND_EXCEPTION,
            Self::InvalidOperationException => TypeId::INVALID_OPERATION_EXCEPTION,
            Self::AggregateException => TypeId::AGGREGATE_EXCEPTION,
            Self::JsonException => TypeId::JSON_EXCEPTION,
            Self::HttpRequestException => TypeId::HTTP_REQUEST_EXCEPTION,
            Self::TargetInvocationException => TypeId::TARGET_INVOCATION_EXCEPTION,
            Self::NotSupportedException => TypeId::NOT_SUPPORTED_EXCEPTION,
            Self::FormatException => TypeId::FORMAT_EXCEPTION,
            Self::RegexParseException => TypeId::REGEX_PARSE_EXCEPTION,
            Self::ObjectDisposedException => TypeId::OBJECT_DISPOSED_EXCEPTION,
            Self::OperationCanceledException => TypeId::OPERATION_CANCELED_EXCEPTION,
            Self::TaskCanceledException => TypeId::TASK_CANCELED_EXCEPTION,
            Self::SemaphoreFullException => TypeId::SEMAPHORE_FULL_EXCEPTION,
            Self::ChannelClosedException => TypeId::CHANNEL_CLOSED_EXCEPTION,
            Self::InvalidDataException => TypeId::INVALID_DATA_EXCEPTION,
            Self::UriFormatException => TypeId::URI_FORMAT_EXCEPTION,
            Self::EndOfStreamException => TypeId::END_OF_STREAM_EXCEPTION,
            Self::SocketException => TypeId::SOCKET_EXCEPTION,
            Self::MissingMethodException => TypeId::MISSING_METHOD_EXCEPTION,
            Self::XmlException => TypeId::XML_EXCEPTION,
            Self::ArithmeticException => TypeId::ARITHMETIC_EXCEPTION,
            Self::WebSocketException => TypeId::WEB_SOCKET_EXCEPTION,
            Self::OutOfMemoryException => TypeId::OUT_OF_MEMORY_EXCEPTION,
            Self::CryptographicException => TypeId::CRYPTOGRAPHIC_EXCEPTION,
            Self::AuthenticationTagMismatchException => {
                TypeId::AUTHENTICATION_TAG_MISMATCH_EXCEPTION
            }
            Self::LockRecursionException => TypeId::LOCK_RECURSION_EXCEPTION,
        }
    }

    /// Returns the fully qualified .NET type name (`"System.*"` or `"System.Threading.*"`).
    pub const fn full_name(self) -> &'static str {
        match self {
            Self::Exception => "System.Exception",
            Self::SystemException => "System.SystemException",
            Self::NullReferenceException => "System.NullReferenceException",
            Self::DivideByZeroException => "System.DivideByZeroException",
            Self::IndexOutOfRangeException => "System.IndexOutOfRangeException",
            Self::InvalidCastException => "System.InvalidCastException",
            Self::OverflowException => "System.OverflowException",
            Self::ArgumentException => "System.ArgumentException",
            Self::ArgumentNullException => "System.ArgumentNullException",
            Self::ArgumentOutOfRangeException => "System.ArgumentOutOfRangeException",
            Self::SynchronizationLockException => "System.Threading.SynchronizationLockException",
            Self::KeyNotFoundException => "System.Collections.Generic.KeyNotFoundException",
            Self::IoException => "System.IO.IOException",
            Self::FileNotFoundException => "System.IO.FileNotFoundException",
            Self::DirectoryNotFoundException => "System.IO.DirectoryNotFoundException",
            Self::DllNotFoundException => "System.DllNotFoundException",
            Self::EntryPointNotFoundException => "System.EntryPointNotFoundException",
            Self::InvalidOperationException => "System.InvalidOperationException",
            Self::AggregateException => "System.AggregateException",
            Self::JsonException => "System.Text.Json.JsonException",
            Self::HttpRequestException => "System.Net.Http.HttpRequestException",
            Self::TargetInvocationException => "System.Reflection.TargetInvocationException",
            Self::NotSupportedException => "System.NotSupportedException",
            Self::FormatException => "System.FormatException",
            Self::RegexParseException => "System.Text.RegularExpressions.RegexParseException",
            Self::ObjectDisposedException => "System.ObjectDisposedException",
            Self::OperationCanceledException => "System.OperationCanceledException",
            Self::TaskCanceledException => "System.Threading.Tasks.TaskCanceledException",
            Self::SemaphoreFullException => "System.Threading.SemaphoreFullException",
            Self::ChannelClosedException => "System.Threading.Channels.ChannelClosedException",
            Self::InvalidDataException => "System.IO.InvalidDataException",
            Self::UriFormatException => "System.UriFormatException",
            Self::EndOfStreamException => "System.IO.EndOfStreamException",
            Self::SocketException => "System.Net.Sockets.SocketException",
            Self::MissingMethodException => "System.MissingMethodException",
            Self::XmlException => "System.Xml.XmlException",
            Self::ArithmeticException => "System.ArithmeticException",
            Self::WebSocketException => "System.Net.WebSockets.WebSocketException",
            Self::OutOfMemoryException => "System.OutOfMemoryException",
            Self::CryptographicException => "System.Security.Cryptography.CryptographicException",
            Self::AuthenticationTagMismatchException => {
                "System.Security.Cryptography.AuthenticationTagMismatchException"
            }
            Self::LockRecursionException => "System.Threading.LockRecursionException",
        }
    }

    /// Returns the canonical `.NET 10` default message for this built-in exception type.
    pub const fn default_message(self) -> &'static str {
        match self {
            Self::Exception => "Exception of type 'System.Exception' was thrown.",
            Self::SystemException => "System error.",
            Self::NullReferenceException => "Object reference not set to an instance of an object.",
            Self::DivideByZeroException => "Attempted to divide by zero.",
            Self::IndexOutOfRangeException => "Index was outside the bounds of the array.",
            Self::InvalidCastException => "Specified cast is not valid.",
            Self::OverflowException => "Arithmetic operation resulted in an overflow.",
            Self::ArgumentException => "Value does not fall within the expected range.",
            Self::ArgumentNullException => "Value cannot be null.",
            Self::ArgumentOutOfRangeException => {
                "Specified argument was out of the range of valid values."
            }
            Self::SynchronizationLockException => {
                "Object synchronization method was called from an unsynchronized block of code."
            }
            Self::KeyNotFoundException => "The given key was not present in the dictionary.",
            Self::IoException => "I/O error occurred.",
            Self::FileNotFoundException => "Unable to find the specified file.",
            Self::DirectoryNotFoundException => {
                "Attempted to access a path that is not on the disk."
            }
            Self::DllNotFoundException => "Dll was not found.",
            Self::EntryPointNotFoundException => "Entry point was not found.",
            Self::InvalidOperationException => {
                "Operation is not valid due to the current state of the object."
            }
            Self::AggregateException => "One or more errors occurred.",
            Self::JsonException => "The JSON value could not be converted.",
            Self::HttpRequestException => "An error occurred while sending the request.",
            Self::TargetInvocationException => {
                "Exception has been thrown by the target of an invocation."
            }
            Self::NotSupportedException => "Specified method is not supported.",
            Self::FormatException => "One of the identified items was in an invalid format.",
            Self::RegexParseException => "Invalid pattern.",
            Self::ObjectDisposedException => "Cannot access a closed object.",
            Self::OperationCanceledException => "The operation was canceled.",
            Self::TaskCanceledException => "A task was canceled.",
            Self::SemaphoreFullException => {
                "Adding the specified count to the semaphore would cause it to exceed its maximum count."
            }
            Self::ChannelClosedException => "The channel has been closed.",
            Self::InvalidDataException => "Found invalid data while decoding.",
            Self::UriFormatException => {
                "Invalid URI: The format of the URI could not be determined."
            }
            Self::EndOfStreamException => "Unable to read beyond the end of the stream.",
            Self::SocketException => "A socket operation failed.",
            Self::MissingMethodException => "Attempted to access a missing method.",
            Self::XmlException => "An XML error has occurred.",
            Self::ArithmeticException => "Overflow or underflow in the arithmetic operation.",
            Self::WebSocketException => "An internal WebSocket error occurred.",
            Self::OutOfMemoryException => {
                "Insufficient memory to continue the execution of the program."
            }
            Self::CryptographicException => "Error occurred during a cryptographic operation.",
            Self::AuthenticationTagMismatchException => {
                "The computed authentication tag did not match the input authentication tag."
            }
            Self::LockRecursionException => {
                "Recursive read lock acquisitions not allowed in this mode."
            }
        }
    }

    /// Maps a `(namespace, name)` pair from a `TypeRef` to a [`BuiltInExceptionKind`], if any.
    pub fn from_namespace_and_name(namespace: &str, name: &str) -> Option<Self> {
        match (namespace, name) {
            ("System", "Exception") => Some(Self::Exception),
            ("System", "SystemException") => Some(Self::SystemException),
            ("System", "NullReferenceException") => Some(Self::NullReferenceException),
            ("System", "DivideByZeroException") => Some(Self::DivideByZeroException),
            ("System", "IndexOutOfRangeException") => Some(Self::IndexOutOfRangeException),
            ("System", "InvalidCastException") => Some(Self::InvalidCastException),
            ("System", "OverflowException") => Some(Self::OverflowException),
            ("System", "ArgumentException") => Some(Self::ArgumentException),
            ("System", "ArgumentNullException") => Some(Self::ArgumentNullException),
            ("System", "ArgumentOutOfRangeException") => Some(Self::ArgumentOutOfRangeException),
            ("System.Threading", "SynchronizationLockException") => {
                Some(Self::SynchronizationLockException)
            }
            ("System.Collections.Generic", "KeyNotFoundException") => {
                Some(Self::KeyNotFoundException)
            }
            ("System.IO", "IOException") => Some(Self::IoException),
            ("System.IO", "FileNotFoundException") => Some(Self::FileNotFoundException),
            ("System.IO", "DirectoryNotFoundException") => Some(Self::DirectoryNotFoundException),
            ("System", "DllNotFoundException") => Some(Self::DllNotFoundException),
            ("System", "EntryPointNotFoundException") => Some(Self::EntryPointNotFoundException),
            ("System", "InvalidOperationException") => Some(Self::InvalidOperationException),
            ("System", "AggregateException") => Some(Self::AggregateException),
            ("System.Text.Json", "JsonException") => Some(Self::JsonException),
            ("System.Net.Http", "HttpRequestException") => Some(Self::HttpRequestException),
            ("System.Reflection", "TargetInvocationException") => {
                Some(Self::TargetInvocationException)
            }
            ("System", "NotSupportedException") => Some(Self::NotSupportedException),
            ("System", "FormatException") => Some(Self::FormatException),
            ("System.Text.RegularExpressions", "RegexParseException") => {
                Some(Self::RegexParseException)
            }
            ("System", "ObjectDisposedException") => Some(Self::ObjectDisposedException),
            ("System", "OperationCanceledException") => Some(Self::OperationCanceledException),
            ("System.Threading.Tasks", "TaskCanceledException") => {
                Some(Self::TaskCanceledException)
            }
            ("System.Threading", "SemaphoreFullException") => Some(Self::SemaphoreFullException),
            ("System.Threading.Channels", "ChannelClosedException") => {
                Some(Self::ChannelClosedException)
            }
            ("System.IO", "InvalidDataException") => Some(Self::InvalidDataException),
            ("System", "UriFormatException") => Some(Self::UriFormatException),
            ("System.IO", "EndOfStreamException") => Some(Self::EndOfStreamException),
            ("System.Net.Sockets", "SocketException") => Some(Self::SocketException),
            ("System", "MissingMethodException") => Some(Self::MissingMethodException),
            ("System.Xml", "XmlException") => Some(Self::XmlException),
            ("System", "ArithmeticException") => Some(Self::ArithmeticException),
            ("System.Net.WebSockets", "WebSocketException") => Some(Self::WebSocketException),
            ("System", "OutOfMemoryException") => Some(Self::OutOfMemoryException),
            ("System.Security.Cryptography", "CryptographicException") => {
                Some(Self::CryptographicException)
            }
            ("System.Security.Cryptography", "AuthenticationTagMismatchException") => {
                Some(Self::AuthenticationTagMismatchException)
            }
            ("System.Threading", "LockRecursionException") => Some(Self::LockRecursionException),
            _ => None,
        }
    }

    /// Maps a runtime [`TypeId`] to a [`BuiltInExceptionKind`], if it is one of the built-ins.
    pub const fn from_type_id(type_id: TypeId) -> Option<Self> {
        match type_id {
            TypeId::EXCEPTION => Some(Self::Exception),
            TypeId::SYSTEM_EXCEPTION => Some(Self::SystemException),
            TypeId::NULL_REFERENCE_EXCEPTION => Some(Self::NullReferenceException),
            TypeId::DIVIDE_BY_ZERO_EXCEPTION => Some(Self::DivideByZeroException),
            TypeId::INDEX_OUT_OF_RANGE_EXCEPTION => Some(Self::IndexOutOfRangeException),
            TypeId::INVALID_CAST_EXCEPTION => Some(Self::InvalidCastException),
            TypeId::OVERFLOW_EXCEPTION => Some(Self::OverflowException),
            TypeId::ARGUMENT_EXCEPTION => Some(Self::ArgumentException),
            TypeId::ARGUMENT_NULL_EXCEPTION => Some(Self::ArgumentNullException),
            TypeId::ARGUMENT_OUT_OF_RANGE_EXCEPTION => Some(Self::ArgumentOutOfRangeException),
            TypeId::SYNCHRONIZATION_LOCK_EXCEPTION => Some(Self::SynchronizationLockException),
            TypeId::KEY_NOT_FOUND_EXCEPTION => Some(Self::KeyNotFoundException),
            TypeId::IO_EXCEPTION => Some(Self::IoException),
            TypeId::FILE_NOT_FOUND_EXCEPTION => Some(Self::FileNotFoundException),
            TypeId::DIRECTORY_NOT_FOUND_EXCEPTION => Some(Self::DirectoryNotFoundException),
            TypeId::DLL_NOT_FOUND_EXCEPTION => Some(Self::DllNotFoundException),
            TypeId::ENTRY_POINT_NOT_FOUND_EXCEPTION => Some(Self::EntryPointNotFoundException),
            TypeId::INVALID_OPERATION_EXCEPTION => Some(Self::InvalidOperationException),
            TypeId::AGGREGATE_EXCEPTION => Some(Self::AggregateException),
            TypeId::JSON_EXCEPTION => Some(Self::JsonException),
            TypeId::HTTP_REQUEST_EXCEPTION => Some(Self::HttpRequestException),
            TypeId::TARGET_INVOCATION_EXCEPTION => Some(Self::TargetInvocationException),
            TypeId::NOT_SUPPORTED_EXCEPTION => Some(Self::NotSupportedException),
            TypeId::FORMAT_EXCEPTION => Some(Self::FormatException),
            TypeId::REGEX_PARSE_EXCEPTION => Some(Self::RegexParseException),
            TypeId::OBJECT_DISPOSED_EXCEPTION => Some(Self::ObjectDisposedException),
            TypeId::OPERATION_CANCELED_EXCEPTION => Some(Self::OperationCanceledException),
            TypeId::TASK_CANCELED_EXCEPTION => Some(Self::TaskCanceledException),
            TypeId::SEMAPHORE_FULL_EXCEPTION => Some(Self::SemaphoreFullException),
            TypeId::CHANNEL_CLOSED_EXCEPTION => Some(Self::ChannelClosedException),
            TypeId::INVALID_DATA_EXCEPTION => Some(Self::InvalidDataException),
            TypeId::URI_FORMAT_EXCEPTION => Some(Self::UriFormatException),
            TypeId::END_OF_STREAM_EXCEPTION => Some(Self::EndOfStreamException),
            TypeId::SOCKET_EXCEPTION => Some(Self::SocketException),
            TypeId::MISSING_METHOD_EXCEPTION => Some(Self::MissingMethodException),
            TypeId::XML_EXCEPTION => Some(Self::XmlException),
            TypeId::ARITHMETIC_EXCEPTION => Some(Self::ArithmeticException),
            TypeId::WEB_SOCKET_EXCEPTION => Some(Self::WebSocketException),
            TypeId::OUT_OF_MEMORY_EXCEPTION => Some(Self::OutOfMemoryException),
            TypeId::CRYPTOGRAPHIC_EXCEPTION => Some(Self::CryptographicException),
            TypeId::AUTHENTICATION_TAG_MISMATCH_EXCEPTION => {
                Some(Self::AuthenticationTagMismatchException)
            }
            TypeId::LOCK_RECURSION_EXCEPTION => Some(Self::LockRecursionException),
            _ => None,
        }
    }
}

/// Returns `true` if `type_id` is `System.Exception` or derives from it.
pub fn is_exception_type(types: &TypeTable, type_id: TypeId) -> bool {
    types.is_subtype_of(type_id, TypeId::EXCEPTION)
}

/// Allocates a managed exception object of `type_id` on `heap` with an optional message
/// stored in the inherited `System.Exception._message` slot (`slot 0`).
///
/// # Errors
///
/// Returns a [`ForgeError`] if `type_id` does not derive from `System.Exception` or if
/// heap allocation fails.
pub fn allocate_exception(
    heap: &mut GcHeap,
    types: &TypeTable,
    type_id: TypeId,
    message: Option<&str>,
) -> Result<GcRef> {
    if !is_exception_type(types, type_id) {
        return Err(ForgeError::runtime(
            560,
            format!("cannot allocate non-exception type {type_id} as a managed exception"),
        ));
    }
    let mut fields = types.default_instance_fields(type_id)?;
    if let Some(msg) = message {
        let msg_ref = heap.alloc_string(msg)?;
        if let Some(slot) = fields.get_mut(EXCEPTION_MESSAGE_FIELD_SLOT) {
            *slot = ManagedValue::Object(msg_ref);
        }
    }
    heap.alloc_instance(type_id, fields)
}

/// Updates the `_message` field of a managed exception object on `heap`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `exception_ref` is invalid or lacks slot `0`.
pub fn set_exception_message(
    heap: &mut GcHeap,
    exception_ref: GcRef,
    message_ref: Option<GcRef>,
) -> Result<()> {
    let val = match message_ref {
        Some(r) => ManagedValue::Object(r),
        None => ManagedValue::Null,
    };
    heap.set_field(exception_ref, EXCEPTION_MESSAGE_FIELD_SLOT, val)
}

/// Reads the managed `Message` string of an exception object, computing the canonical
/// `.NET 10` fallback message if `_message` is `null`.
///
/// # Errors
///
/// Returns a [`ForgeError`] if `exception_ref` is invalid or its `_message` slot is corrupt.
pub fn exception_message(heap: &GcHeap, types: &TypeTable, exception_ref: GcRef) -> Result<String> {
    let type_id = heap.object_type_id(exception_ref)?;
    if let Ok(mv) = heap.get_field(exception_ref, EXCEPTION_MESSAGE_FIELD_SLOT)
        && let ManagedValue::Object(msg_ref) = mv
    {
        return Ok(heap.get_string(msg_ref)?.to_owned());
    }
    if let Some(builtin) = BuiltInExceptionKind::from_type_id(type_id) {
        return Ok(builtin.default_message().to_owned());
    }
    let full_name = types
        .get(type_id)
        .map_or("System.Exception", |d| d.full_name.as_str());
    Ok(format!("Exception of type '{full_name}' was thrown."))
}
