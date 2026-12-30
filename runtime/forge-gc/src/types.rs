//! Core managed value, handle, and heap object definitions for `forge-gc`.

use core::fmt;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::Instant;

/// Runtime type identifier assigned by `forge-cts` (with reserved well-known built-in IDs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TypeId(u32);

impl TypeId {
    /// Built-in runtime type identifier for `System.Object`.
    pub const OBJECT: Self = Self(1);
    /// Built-in runtime type identifier for `System.String`.
    pub const STRING: Self = Self(2);
    /// Built-in runtime type identifier for `System.Array`.
    pub const ARRAY: Self = Self(3);
    /// Built-in runtime type identifier for `System.Exception`.
    pub const EXCEPTION: Self = Self(4);
    /// Built-in runtime type identifier for `System.SystemException`.
    pub const SYSTEM_EXCEPTION: Self = Self(5);
    /// Built-in runtime type identifier for `System.NullReferenceException`.
    pub const NULL_REFERENCE_EXCEPTION: Self = Self(6);
    /// Built-in runtime type identifier for `System.DivideByZeroException`.
    pub const DIVIDE_BY_ZERO_EXCEPTION: Self = Self(7);
    /// Built-in runtime type identifier for `System.IndexOutOfRangeException`.
    pub const INDEX_OUT_OF_RANGE_EXCEPTION: Self = Self(8);
    /// Built-in runtime type identifier for `System.InvalidCastException`.
    pub const INVALID_CAST_EXCEPTION: Self = Self(9);
    /// Built-in runtime type identifier for `System.OverflowException`.
    pub const OVERFLOW_EXCEPTION: Self = Self(10);
    /// Built-in runtime type identifier for `System.Delegate`.
    pub const DELEGATE: Self = Self(11);
    /// Built-in runtime type identifier for `System.MulticastDelegate`.
    pub const MULTICAST_DELEGATE: Self = Self(12);
    /// Built-in runtime type identifier for `System.ValueType`.
    pub const VALUE_TYPE: Self = Self(13);
    /// Built-in runtime type identifier for `System.Boolean`.
    pub const BOOLEAN: Self = Self(14);
    /// Built-in runtime type identifier for `System.Char`.
    pub const CHAR: Self = Self(15);
    /// Built-in runtime type identifier for `System.SByte`.
    pub const SBYTE: Self = Self(16);
    /// Built-in runtime type identifier for `System.Byte`.
    pub const BYTE: Self = Self(17);
    /// Built-in runtime type identifier for `System.Int16`.
    pub const INT16: Self = Self(18);
    /// Built-in runtime type identifier for `System.UInt16`.
    pub const UINT16: Self = Self(19);
    /// Built-in runtime type identifier for `System.Int32`.
    pub const INT32: Self = Self(20);
    /// Built-in runtime type identifier for `System.UInt32`.
    pub const UINT32: Self = Self(21);
    /// Built-in runtime type identifier for `System.Int64`.
    pub const INT64: Self = Self(22);
    /// Built-in runtime type identifier for `System.UInt64`.
    pub const UINT64: Self = Self(23);
    /// Built-in runtime type identifier for `System.IntPtr`.
    pub const INT_PTR: Self = Self(24);
    /// Built-in runtime type identifier for `System.UIntPtr`.
    pub const UINT_PTR: Self = Self(25);
    /// Built-in runtime type identifier for `System.ArgumentException`.
    pub const ARGUMENT_EXCEPTION: Self = Self(26);
    /// Built-in runtime type identifier for `System.ArgumentNullException`.
    pub const ARGUMENT_NULL_EXCEPTION: Self = Self(27);
    /// Built-in runtime type identifier for `System.ArgumentOutOfRangeException`.
    pub const ARGUMENT_OUT_OF_RANGE_EXCEPTION: Self = Self(28);
    /// Built-in runtime type identifier for `System.Threading.SynchronizationLockException`.
    pub const SYNCHRONIZATION_LOCK_EXCEPTION: Self = Self(29);
    /// Built-in runtime type identifier for `System.Text.StringBuilder`.
    pub const STRING_BUILDER: Self = Self(30);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.List<T>`.
    pub const LIST: Self = Self(31);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.Dictionary<TKey, TValue>`.
    pub const DICTIONARY: Self = Self(32);
    /// Built-in runtime type identifier for `System.Collections.Generic.KeyNotFoundException`.
    pub const KEY_NOT_FOUND_EXCEPTION: Self = Self(33);
    /// Built-in runtime type identifier for `System.IO.IOException`.
    pub const IO_EXCEPTION: Self = Self(34);
    /// Built-in runtime type identifier for `System.IO.FileNotFoundException`.
    pub const FILE_NOT_FOUND_EXCEPTION: Self = Self(35);
    /// Built-in runtime type identifier for `System.IO.DirectoryNotFoundException`.
    pub const DIRECTORY_NOT_FOUND_EXCEPTION: Self = Self(36);
    /// Built-in runtime type identifier for `System.DllNotFoundException`.
    pub const DLL_NOT_FOUND_EXCEPTION: Self = Self(37);
    /// Built-in runtime type identifier for `System.EntryPointNotFoundException`.
    pub const ENTRY_POINT_NOT_FOUND_EXCEPTION: Self = Self(38);
    /// Built-in runtime type identifier for `System.InvalidOperationException`.
    pub const INVALID_OPERATION_EXCEPTION: Self = Self(39);
    /// Built-in runtime type identifier for `System.AggregateException`.
    pub const AGGREGATE_EXCEPTION: Self = Self(40);
    /// Built-in runtime type identifier for `System.Threading.Tasks.Task`.
    pub const TASK: Self = Self(41);
    /// Built-in runtime type identifier for open generic `System.Threading.Tasks.Task<T>`.
    pub const TASK_OF_T: Self = Self(42);
    /// Built-in runtime type identifier for `System.Runtime.CompilerServices.TaskAwaiter`.
    pub const TASK_AWAITER: Self = Self(43);
    /// Built-in runtime type identifier for open generic `System.Runtime.CompilerServices.TaskAwaiter<T>`.
    pub const TASK_AWAITER_OF_T: Self = Self(44);
    /// Built-in runtime type identifier for `System.Runtime.CompilerServices.AsyncTaskMethodBuilder`.
    pub const ASYNC_TASK_METHOD_BUILDER: Self = Self(45);
    /// Built-in runtime type identifier for open generic `System.Runtime.CompilerServices.AsyncTaskMethodBuilder<T>`.
    pub const ASYNC_TASK_METHOD_BUILDER_OF_T: Self = Self(46);
    /// Built-in runtime type identifier for `System.Runtime.CompilerServices.IAsyncStateMachine`.
    pub const IASYNC_STATE_MACHINE: Self = Self(47);
    /// Built-in runtime type identifier for `System.Type`.
    pub const TYPE: Self = Self(48);
    /// Built-in runtime type identifier for `System.RuntimeTypeHandle`.
    pub const RUNTIME_TYPE_HANDLE: Self = Self(49);
    /// Built-in runtime type identifier for `System.Reflection.MemberInfo`.
    pub const MEMBER_INFO: Self = Self(50);
    /// Built-in runtime type identifier for `System.Reflection.MethodBase`.
    pub const METHOD_BASE: Self = Self(51);
    /// Built-in runtime type identifier for `System.Reflection.MethodInfo`.
    pub const METHOD_INFO: Self = Self(52);
    /// Built-in runtime type identifier for `System.Reflection.FieldInfo`.
    pub const FIELD_INFO: Self = Self(53);
    /// Built-in runtime type identifier for `System.Reflection.PropertyInfo`.
    pub const PROPERTY_INFO: Self = Self(54);
    /// Built-in runtime type identifier for `System.Text.Json.JsonException`.
    pub const JSON_EXCEPTION: Self = Self(55);
    /// Built-in runtime type identifier for `System.Net.Http.HttpClient`.
    pub const HTTP_CLIENT: Self = Self(56);
    /// Built-in runtime type identifier for `System.Net.Http.HttpResponseMessage`.
    pub const HTTP_RESPONSE_MESSAGE: Self = Self(57);
    /// Built-in runtime type identifier for `System.Net.Http.HttpContent`.
    pub const HTTP_CONTENT: Self = Self(58);
    /// Built-in runtime type identifier for `System.Net.Http.HttpRequestException`.
    pub const HTTP_REQUEST_EXCEPTION: Self = Self(59);
    /// Built-in runtime type identifier for `System.Reflection.TargetInvocationException`.
    pub const TARGET_INVOCATION_EXCEPTION: Self = Self(60);
    /// Built-in runtime type identifier for `System.Threading.Thread`.
    pub const THREAD: Self = Self(61);
    /// Built-in runtime type identifier for open generic `System.Func<TResult>`.
    pub const FUNC_1: Self = Self(62);
    /// Built-in runtime type identifier for `System.Action` (and `System.Threading.ThreadStart`).
    pub const ACTION: Self = Self(63);
    /// Built-in runtime type identifier for `System.Single` (`float` / `r4`).
    pub const SINGLE: Self = Self(64);
    /// Built-in runtime type identifier for `System.Double` (`double` / `r8`).
    pub const DOUBLE: Self = Self(65);
    /// Built-in runtime type identifier for `System.NotSupportedException`.
    pub const NOT_SUPPORTED_EXCEPTION: Self = Self(66);
    /// Built-in runtime type identifier for `System.IDisposable`.
    pub const IDISPOSABLE: Self = Self(67);
    /// Built-in runtime type identifier for `System.Collections.IEnumerable`.
    pub const IENUMERABLE: Self = Self(68);
    /// Built-in runtime type identifier for `System.Collections.IEnumerator`.
    pub const IENUMERATOR: Self = Self(69);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.IEnumerable<T>`.
    pub const IENUMERABLE_OF_T: Self = Self(70);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.IEnumerator<T>`.
    pub const IENUMERATOR_OF_T: Self = Self(71);
    /// Built-in runtime type identifier for open generic `System.Linq.IOrderedEnumerable<T>`.
    pub const IORDERED_ENUMERABLE_OF_T: Self = Self(72);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.ICollection<T>`.
    pub const ICOLLECTION_OF_T: Self = Self(73);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.IList<T>`.
    pub const ILIST_OF_T: Self = Self(74);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.IReadOnlyCollection<T>`.
    pub const IREADONLY_COLLECTION_OF_T: Self = Self(75);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.IReadOnlyList<T>`.
    pub const IREADONLY_LIST_OF_T: Self = Self(76);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.KeyValuePair<TKey, TValue>`.
    pub const KEY_VALUE_PAIR: Self = Self(77);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.List<T>.Enumerator`.
    pub const LIST_ENUMERATOR: Self = Self(78);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.Dictionary<K, V>.Enumerator`.
    pub const DICTIONARY_ENUMERATOR: Self = Self(79);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.Dictionary<K, V>.KeyCollection`.
    pub const DICTIONARY_KEY_COLLECTION: Self = Self(80);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.Dictionary<K, V>.KeyCollection.Enumerator`.
    pub const DICTIONARY_KEY_COLLECTION_ENUMERATOR: Self = Self(81);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.Dictionary<K, V>.ValueCollection`.
    pub const DICTIONARY_VALUE_COLLECTION: Self = Self(82);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.Dictionary<K, V>.ValueCollection.Enumerator`.
    pub const DICTIONARY_VALUE_COLLECTION_ENUMERATOR: Self = Self(83);
    /// Built-in runtime type identifier for `System.CharEnumerator`.
    pub const CHAR_ENUMERATOR: Self = Self(84);
    /// Built-in runtime type identifier for open generic `System.Span<T>`.
    pub const SPAN_OF_T: Self = Self(85);
    /// Built-in runtime type identifier for open generic `System.ReadOnlySpan<T>`.
    pub const READONLY_SPAN_OF_T: Self = Self(86);
    /// Built-in runtime type identifier for open generic `System.Span<T>.Enumerator`.
    pub const SPAN_ENUMERATOR: Self = Self(87);
    /// Built-in runtime type identifier for open generic `System.ReadOnlySpan<T>.Enumerator`.
    pub const READONLY_SPAN_ENUMERATOR: Self = Self(88);
    /// Built-in runtime type identifier for internal deferred `System.Linq.Enumerable` sequences.
    pub const LINQ_SEQUENCE: Self = Self(89);
    /// Built-in runtime type identifier for internal deferred `System.Linq.Enumerable` enumerators.
    pub const LINQ_ENUMERATOR: Self = Self(90);
    /// Built-in runtime type identifier for `System.FormatException`.
    pub const FORMAT_EXCEPTION: Self = Self(91);
    /// Built-in runtime type identifier for open generic `System.Nullable<T>`.
    pub const NULLABLE_OF_T: Self = Self(92);
    /// Built-in runtime type identifier for `System.Decimal`.
    pub const DECIMAL: Self = Self(93);
    /// Built-in runtime type identifier for `System.DateTime`.
    pub const DATE_TIME: Self = Self(94);
    /// Built-in runtime type identifier for `System.TimeSpan`.
    pub const TIME_SPAN: Self = Self(95);
    /// Built-in runtime type identifier for `System.Guid`.
    pub const GUID: Self = Self(96);
    /// Built-in runtime type identifier for `System.Runtime.CompilerServices.DefaultInterpolatedStringHandler`.
    pub const DEFAULT_INTERPOLATED_STRING_HANDLER: Self = Self(97);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.EqualityComparer<T>`.
    pub const EQUALITY_COMPARER_OF_T: Self = Self(98);
    /// Built-in runtime type identifier for `System.DayOfWeek`.
    pub const DAY_OF_WEEK: Self = Self(99);
    /// Built-in runtime type identifier for `System.DateTimeKind`.
    pub const DATE_TIME_KIND: Self = Self(100);
    /// Built-in runtime type identifier for `System.StringComparison`.
    pub const STRING_COMPARISON: Self = Self(101);
    /// Built-in runtime type identifier for `System.StringSplitOptions`.
    pub const STRING_SPLIT_OPTIONS: Self = Self(102);
    /// Built-in runtime type identifier for `System.MidpointRounding`.
    pub const MIDPOINT_ROUNDING: Self = Self(103);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.HashSet<T>`.
    pub const HASH_SET: Self = Self(104);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.HashSet<T>.Enumerator`.
    pub const HASH_SET_ENUMERATOR: Self = Self(105);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.Queue<T>`.
    pub const QUEUE: Self = Self(106);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.Queue<T>.Enumerator`.
    pub const QUEUE_ENUMERATOR: Self = Self(107);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.Stack<T>`.
    pub const STACK: Self = Self(108);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.Stack<T>.Enumerator`.
    pub const STACK_ENUMERATOR: Self = Self(109);
    /// Built-in runtime type identifier for open generic `System.Collections.Concurrent.ConcurrentDictionary<TKey, TValue>`.
    pub const CONCURRENT_DICTIONARY: Self = Self(110);
    /// Built-in runtime type identifier for `System.Text.Encoding`.
    pub const ENCODING: Self = Self(111);
    /// Built-in runtime type identifier for `System.IO.Stream`.
    pub const STREAM: Self = Self(112);
    /// Built-in runtime type identifier for `System.IO.MemoryStream`.
    pub const MEMORY_STREAM: Self = Self(113);
    /// Built-in runtime type identifier for `System.IO.TextReader`.
    pub const TEXT_READER: Self = Self(114);
    /// Built-in runtime type identifier for `System.IO.StreamReader`.
    pub const STREAM_READER: Self = Self(115);
    /// Built-in runtime type identifier for `System.IO.TextWriter`.
    pub const TEXT_WRITER: Self = Self(116);
    /// Built-in runtime type identifier for `System.IO.StreamWriter`.
    pub const STREAM_WRITER: Self = Self(117);
    /// Built-in runtime type identifier for `System.IO.SeekOrigin`.
    pub const SEEK_ORIGIN: Self = Self(118);
    /// Built-in runtime type identifier for `System.Diagnostics.Stopwatch`.
    pub const STOPWATCH: Self = Self(119);
    /// Built-in runtime type identifier for `System.Text.RegularExpressions.Regex`.
    pub const REGEX: Self = Self(120);
    /// Built-in runtime type identifier for `System.Text.RegularExpressions.RegexOptions`.
    pub const REGEX_OPTIONS: Self = Self(121);
    /// Built-in runtime type identifier for `System.Text.RegularExpressions.Match`.
    pub const REGEX_MATCH: Self = Self(122);
    /// Built-in runtime type identifier for `System.Text.RegularExpressions.Group`.
    pub const REGEX_GROUP: Self = Self(123);
    /// Built-in runtime type identifier for `System.Text.RegularExpressions.Capture`.
    pub const REGEX_CAPTURE: Self = Self(124);
    /// Built-in runtime type identifier for `System.Text.RegularExpressions.GroupCollection`.
    pub const REGEX_GROUP_COLLECTION: Self = Self(125);
    /// Built-in runtime type identifier for `System.Text.RegularExpressions.MatchCollection`.
    pub const REGEX_MATCH_COLLECTION: Self = Self(126);
    /// Built-in runtime type identifier for `System.Text.RegularExpressions.RegexParseException`.
    pub const REGEX_PARSE_EXCEPTION: Self = Self(127);
    /// Built-in runtime type identifier for `System.ObjectDisposedException`.
    pub const OBJECT_DISPOSED_EXCEPTION: Self = Self(128);
    /// Built-in runtime type identifier for `System.OperationCanceledException`.
    pub const OPERATION_CANCELED_EXCEPTION: Self = Self(129);
    /// Built-in runtime type identifier for `System.Threading.Tasks.TaskCanceledException`.
    pub const TASK_CANCELED_EXCEPTION: Self = Self(130);
    /// Built-in runtime type identifier for `System.Threading.SemaphoreFullException`.
    pub const SEMAPHORE_FULL_EXCEPTION: Self = Self(131);
    /// Built-in runtime type identifier for `System.Threading.Channels.ChannelClosedException`.
    pub const CHANNEL_CLOSED_EXCEPTION: Self = Self(132);
    /// Built-in runtime type identifier for `System.Threading.CancellationTokenSource`.
    pub const CANCELLATION_TOKEN_SOURCE: Self = Self(133);
    /// Built-in runtime type identifier for `System.Threading.CancellationToken`.
    pub const CANCELLATION_TOKEN: Self = Self(134);
    /// Built-in runtime type identifier for `System.Threading.CancellationTokenRegistration`.
    pub const CANCELLATION_TOKEN_REGISTRATION: Self = Self(135);
    /// Built-in runtime type identifier for `System.Threading.Tasks.TaskCompletionSource`.
    pub const TASK_COMPLETION_SOURCE: Self = Self(136);
    /// Built-in runtime type identifier for open generic `System.Threading.Tasks.TaskCompletionSource<T>`.
    pub const TASK_COMPLETION_SOURCE_OF_T: Self = Self(137);
    /// Built-in runtime type identifier for `System.Threading.SemaphoreSlim`.
    pub const SEMAPHORE_SLIM: Self = Self(138);
    /// Built-in runtime type identifier for `System.Threading.Channels.Channel`.
    pub const CHANNEL: Self = Self(139);
    /// Built-in runtime type identifier for open generic `System.Threading.Channels.Channel<T>`.
    pub const CHANNEL_OF_T: Self = Self(140);
    /// Built-in runtime type identifier for open generic `System.Threading.Channels.Channel<TWrite, TRead>`.
    pub const CHANNEL_OF_TW_TR: Self = Self(141);
    /// Built-in runtime type identifier for open generic `System.Threading.Channels.ChannelReader<T>`.
    pub const CHANNEL_READER_OF_T: Self = Self(142);
    /// Built-in runtime type identifier for open generic `System.Threading.Channels.ChannelWriter<T>`.
    pub const CHANNEL_WRITER_OF_T: Self = Self(143);
    /// Built-in runtime type identifier for `System.Threading.Tasks.ValueTask`.
    pub const VALUE_TASK: Self = Self(144);
    /// Built-in runtime type identifier for open generic `System.Threading.Tasks.ValueTask<T>`.
    pub const VALUE_TASK_OF_T: Self = Self(145);
    /// Built-in runtime type identifier for `System.Runtime.CompilerServices.ValueTaskAwaiter`.
    pub const VALUE_TASK_AWAITER: Self = Self(146);
    /// Built-in runtime type identifier for open generic `System.Runtime.CompilerServices.ValueTaskAwaiter<T>`.
    pub const VALUE_TASK_AWAITER_OF_T: Self = Self(147);
    /// Built-in runtime type identifier for `System.Runtime.CompilerServices.AsyncValueTaskMethodBuilder`.
    pub const ASYNC_VALUE_TASK_METHOD_BUILDER: Self = Self(148);
    /// Built-in runtime type identifier for open generic `System.Runtime.CompilerServices.AsyncValueTaskMethodBuilder<T>`.
    pub const ASYNC_VALUE_TASK_METHOD_BUILDER_OF_T: Self = Self(149);
    /// Built-in runtime type identifier for `System.Threading.Channels.BoundedChannelOptions`.
    pub const BOUNDED_CHANNEL_OPTIONS: Self = Self(150);
    /// Built-in runtime type identifier for `System.Threading.Channels.UnboundedChannelOptions`.
    pub const UNBOUNDED_CHANNEL_OPTIONS: Self = Self(151);
    /// Built-in runtime type identifier for `System.Threading.Channels.BoundedChannelFullMode`.
    pub const BOUNDED_CHANNEL_FULL_MODE: Self = Self(152);
    /// Built-in runtime type identifier for `System.Threading.Tasks.TaskCreationOptions`.
    pub const TASK_CREATION_OPTIONS: Self = Self(153);
    /// Built-in runtime type identifier for `System.IO.InvalidDataException`.
    pub const INVALID_DATA_EXCEPTION: Self = Self(154);
    /// Built-in runtime type identifier for `System.Numerics.BigInteger`.
    pub const BIG_INTEGER: Self = Self(155);
    /// Built-in runtime type identifier for `System.Text.Json.JsonDocument`.
    pub const JSON_DOCUMENT: Self = Self(156);
    /// Built-in runtime type identifier for `System.Text.Json.JsonElement`.
    pub const JSON_ELEMENT: Self = Self(157);
    /// Built-in runtime type identifier for `System.Text.Json.JsonProperty`.
    pub const JSON_PROPERTY: Self = Self(158);
    /// Built-in runtime type identifier for `System.Text.Json.JsonValueKind`.
    pub const JSON_VALUE_KIND: Self = Self(159);
    /// Built-in runtime type identifier for `System.Text.Json.JsonElement+ArrayEnumerator`.
    pub const JSON_ARRAY_ENUMERATOR: Self = Self(160);
    /// Built-in runtime type identifier for `System.Text.Json.JsonElement+ObjectEnumerator`.
    pub const JSON_OBJECT_ENUMERATOR: Self = Self(161);
    /// Built-in runtime type identifier for `System.Text.Json.JsonDocumentOptions`.
    pub const JSON_DOCUMENT_OPTIONS: Self = Self(162);
    /// Built-in runtime type identifier for `System.Security.Cryptography.HashAlgorithm`.
    pub const HASH_ALGORITHM: Self = Self(163);
    /// Built-in runtime type identifier for `System.Security.Cryptography.KeyedHashAlgorithm`.
    pub const KEYED_HASH_ALGORITHM: Self = Self(164);
    /// Built-in runtime type identifier for `System.Security.Cryptography.HMAC`.
    pub const HMAC: Self = Self(165);
    /// Built-in runtime type identifier for `System.Security.Cryptography.SHA256`.
    pub const SHA256: Self = Self(166);
    /// Built-in runtime type identifier for `System.Security.Cryptography.HMACSHA256`.
    pub const HMAC_SHA256: Self = Self(167);
    /// Built-in runtime type identifier for `System.Security.Cryptography.CryptographicOperations`.
    pub const CRYPTOGRAPHIC_OPERATIONS: Self = Self(168);
    /// Built-in runtime type identifier for `System.Security.Cryptography.RandomNumberGenerator`.
    pub const RANDOM_NUMBER_GENERATOR: Self = Self(169);
    /// Built-in runtime type identifier for `System.Random`.
    pub const RANDOM: Self = Self(170);
    /// Built-in runtime type identifier for `System.IO.Compression.CompressionMode`.
    pub const COMPRESSION_MODE: Self = Self(171);
    /// Built-in runtime type identifier for `System.IO.Compression.CompressionLevel`.
    pub const COMPRESSION_LEVEL: Self = Self(172);
    /// Built-in runtime type identifier for `System.IO.Compression.GZipStream`.
    pub const GZIP_STREAM: Self = Self(173);
    /// Built-in runtime type identifier for `System.IO.Compression.DeflateStream`.
    pub const DEFLATE_STREAM: Self = Self(174);
    /// Built-in runtime type identifier for `System.UriFormatException`.
    pub const URI_FORMAT_EXCEPTION: Self = Self(175);
    /// Built-in runtime type identifier for `System.IO.EndOfStreamException`.
    pub const END_OF_STREAM_EXCEPTION: Self = Self(176);
    /// Built-in runtime type identifier for `System.Net.Sockets.SocketException`.
    pub const SOCKET_EXCEPTION: Self = Self(177);
    /// Built-in runtime type identifier for `System.MissingMethodException`.
    pub const MISSING_METHOD_EXCEPTION: Self = Self(178);
    /// Built-in runtime type identifier for `System.Uri`.
    pub const URI: Self = Self(179);
    /// Built-in runtime type identifier for `System.UriBuilder`.
    pub const URI_BUILDER: Self = Self(180);
    /// Built-in runtime type identifier for `System.UriKind`.
    pub const URI_KIND: Self = Self(181);
    /// Built-in runtime type identifier for `System.IO.FileStream`.
    pub const FILE_STREAM: Self = Self(182);
    /// Built-in runtime type identifier for `System.IO.FileMode`.
    pub const FILE_MODE: Self = Self(183);
    /// Built-in runtime type identifier for `System.IO.FileAccess`.
    pub const FILE_ACCESS: Self = Self(184);
    /// Built-in runtime type identifier for `System.IO.FileShare`.
    pub const FILE_SHARE: Self = Self(185);
    /// Built-in runtime type identifier for `System.IO.BinaryReader`.
    pub const BINARY_READER: Self = Self(186);
    /// Built-in runtime type identifier for `System.IO.BinaryWriter`.
    pub const BINARY_WRITER: Self = Self(187);
    /// Built-in runtime type identifier for `System.Net.IPAddress`.
    pub const IP_ADDRESS: Self = Self(188);
    /// Built-in runtime type identifier for `System.Net.EndPoint`.
    pub const END_POINT: Self = Self(189);
    /// Built-in runtime type identifier for `System.Net.IPEndPoint`.
    pub const IP_END_POINT: Self = Self(190);
    /// Built-in runtime type identifier for `System.Net.Sockets.TcpListener`.
    pub const TCP_LISTENER: Self = Self(191);
    /// Built-in runtime type identifier for `System.Net.Sockets.TcpClient`.
    pub const TCP_CLIENT: Self = Self(192);
    /// Built-in runtime type identifier for `System.Net.Sockets.NetworkStream`.
    pub const NETWORK_STREAM: Self = Self(193);
    /// Built-in runtime type identifier for `System.Attribute`.
    pub const ATTRIBUTE: Self = Self(194);
    /// Built-in runtime type identifier for `System.Reflection.ConstructorInfo`.
    pub const CONSTRUCTOR_INFO: Self = Self(195);
    /// Built-in runtime type identifier for `System.Activator`.
    pub const ACTIVATOR: Self = Self(196);
    /// Built-in runtime type identifier for `System.Reflection.BindingFlags`.
    pub const BINDING_FLAGS: Self = Self(197);
    /// Built-in runtime type identifier for `System.Enum`.
    pub const ENUM: Self = Self(198);
    /// Built-in runtime type identifier for `System.Reflection.Assembly`.
    pub const ASSEMBLY: Self = Self(199);
    /// Built-in runtime type identifier for `System.Reflection.AssemblyName`.
    pub const ASSEMBLY_NAME: Self = Self(200);
    /// Built-in runtime type identifier for `System.StringComparer`.
    pub const STRING_COMPARER: Self = Self(201);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.IEqualityComparer<T>`.
    pub const IEQUALITY_COMPARER_OF_T: Self = Self(202);
    /// Built-in runtime type identifier for `System.Xml.XmlException`.
    pub const XML_EXCEPTION: Self = Self(203);
    /// Built-in runtime type identifier for `System.Xml.Linq.XObject`.
    pub const XOBJECT: Self = Self(204);
    /// Built-in runtime type identifier for `System.Xml.Linq.XNode`.
    pub const XNODE: Self = Self(205);
    /// Built-in runtime type identifier for `System.Xml.Linq.XContainer`.
    pub const XCONTAINER: Self = Self(206);
    /// Built-in runtime type identifier for `System.Xml.Linq.XElement`.
    pub const XELEMENT: Self = Self(207);
    /// Built-in runtime type identifier for `System.Xml.Linq.XDocument`.
    pub const XDOCUMENT: Self = Self(208);
    /// Built-in runtime type identifier for `System.Xml.Linq.XAttribute`.
    pub const XATTRIBUTE: Self = Self(209);
    /// Built-in runtime type identifier for `System.Xml.Linq.XName`.
    pub const XNAME: Self = Self(210);
    /// Built-in runtime type identifier for `System.Xml.Linq.XDeclaration`.
    pub const XDECLARATION: Self = Self(211);
    /// Built-in runtime type identifier for `System.Text.Json.JsonSerializerOptions`.
    pub const JSON_SERIALIZER_OPTIONS: Self = Self(212);
    /// Built-in runtime type identifier for `System.Text.Json.JsonNamingPolicy`.
    pub const JSON_NAMING_POLICY: Self = Self(213);
    /// Built-in runtime type identifier for `System.Text.Json.JsonWriterOptions`.
    pub const JSON_WRITER_OPTIONS: Self = Self(214);
    /// Built-in runtime type identifier for `System.Text.Json.Utf8JsonWriter`.
    pub const UTF8_JSON_WRITER: Self = Self(215);
    /// Built-in runtime type identifier for `System.Text.Json.Serialization.JsonPropertyNameAttribute`.
    pub const JSON_PROPERTY_NAME_ATTRIBUTE: Self = Self(216);
    /// Built-in runtime type identifier for `System.Text.Json.Serialization.JsonIgnoreAttribute`.
    pub const JSON_IGNORE_ATTRIBUTE: Self = Self(217);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.PriorityQueue<TElement, TPriority>`.
    pub const PRIORITY_QUEUE: Self = Self(218);
    /// Built-in runtime type identifier for `System.Index`.
    pub const INDEX: Self = Self(219);
    /// Built-in runtime type identifier for `System.Range`.
    pub const RANGE: Self = Self(220);
    /// Built-in runtime type identifier for open generic `System.ValueTuple<T1, T2>`.
    pub const VALUE_TUPLE_2: Self = Self(221);
    /// Built-in runtime type identifier for open generic `System.Memory<T>`.
    pub const MEMORY_OF_T: Self = Self(222);
    /// Built-in runtime type identifier for open generic `System.ReadOnlyMemory<T>`.
    pub const READONLY_MEMORY_OF_T: Self = Self(223);
    /// Built-in runtime type identifier for open generic `System.ArraySegment<T>`.
    pub const ARRAY_SEGMENT_OF_T: Self = Self(224);
    /// Built-in runtime type identifier for open generic `System.Buffers.ArrayPool<T>`.
    pub const ARRAY_POOL_OF_T: Self = Self(225);
    /// Built-in runtime type identifier for open generic `System.Collections.Immutable.ImmutableArray<T>`.
    pub const IMMUTABLE_ARRAY_OF_T: Self = Self(226);
    /// Built-in runtime type identifier for open generic `System.Collections.Immutable.ImmutableArray<T>.Builder`.
    pub const IMMUTABLE_ARRAY_BUILDER: Self = Self(227);
    /// Built-in runtime type identifier for open generic `System.Collections.Immutable.ImmutableArray<T>.Enumerator`.
    pub const IMMUTABLE_ARRAY_ENUMERATOR: Self = Self(228);
    /// Built-in runtime type identifier for open generic `System.Collections.Immutable.ImmutableList<T>`.
    pub const IMMUTABLE_LIST_OF_T: Self = Self(229);
    /// Built-in runtime type identifier for open generic `System.Collections.Immutable.ImmutableList<T>.Builder`.
    pub const IMMUTABLE_LIST_BUILDER: Self = Self(230);
    /// Built-in runtime type identifier for open generic `System.Collections.Immutable.ImmutableList<T>.Enumerator`.
    pub const IMMUTABLE_LIST_ENUMERATOR: Self = Self(231);
    /// Built-in runtime type identifier for open generic `System.Collections.Immutable.ImmutableDictionary<TKey, TValue>`.
    pub const IMMUTABLE_DICTIONARY_OF_KV: Self = Self(232);
    /// Built-in runtime type identifier for open generic `System.Collections.Immutable.ImmutableDictionary<TKey, TValue>.Builder`.
    pub const IMMUTABLE_DICTIONARY_BUILDER: Self = Self(233);
    /// Built-in runtime type identifier for open generic `System.Collections.Immutable.ImmutableDictionary<TKey, TValue>.Enumerator`.
    pub const IMMUTABLE_DICTIONARY_ENUMERATOR: Self = Self(234);
    /// Built-in runtime type identifier for static class `System.Collections.Immutable.ImmutableArray`.
    pub const IMMUTABLE_ARRAY_STATIC: Self = Self(235);
    /// Built-in runtime type identifier for static class `System.Collections.Immutable.ImmutableList`.
    pub const IMMUTABLE_LIST_STATIC: Self = Self(236);
    /// Built-in runtime type identifier for static class `System.Collections.Immutable.ImmutableDictionary`.
    pub const IMMUTABLE_DICTIONARY_STATIC: Self = Self(237);
    /// Built-in runtime type identifier for `System.DateOnly`.
    pub const DATE_ONLY: Self = Self(238);
    /// Built-in runtime type identifier for `System.TimeOnly`.
    pub const TIME_ONLY: Self = Self(239);
    /// Built-in runtime type identifier for `System.DateTimeOffset`.
    pub const DATE_TIME_OFFSET: Self = Self(240);
    /// Built-in runtime type identifier for static class `System.Threading.Tasks.Parallel`.
    pub const PARALLEL: Self = Self(241);
    /// Built-in runtime type identifier for `System.Threading.Tasks.ParallelOptions`.
    pub const PARALLEL_OPTIONS: Self = Self(242);
    /// Built-in runtime type identifier for `System.Threading.Tasks.ParallelLoopResult`.
    pub const PARALLEL_LOOP_RESULT: Self = Self(243);
    /// Built-in runtime type identifier for `System.IO.Compression.ZipArchive`.
    pub const ZIP_ARCHIVE: Self = Self(244);
    /// Built-in runtime type identifier for `System.IO.Compression.ZipArchiveEntry`.
    pub const ZIP_ARCHIVE_ENTRY: Self = Self(245);
    /// Built-in runtime type identifier for `System.IO.Compression.ZipArchiveMode`.
    pub const ZIP_ARCHIVE_MODE: Self = Self(246);
    /// Built-in runtime type identifier for static class `System.IO.Compression.ZipFile`.
    pub const ZIP_FILE: Self = Self(247);
    /// Built-in runtime type identifier for internal `System.IO.Stream` returned by `ZipArchiveEntry.Open()`.
    pub const ZIP_ENTRY_STREAM: Self = Self(248);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.IComparer<T>`.
    pub const ICOMPARER_OF_T: Self = Self(249);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.Comparer<T>`.
    pub const COMPARER_OF_T: Self = Self(250);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.SortedDictionary<TKey, TValue>`.
    pub const SORTED_DICTIONARY: Self = Self(251);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.SortedDictionary<K, V>.Enumerator`.
    pub const SORTED_DICTIONARY_ENUMERATOR: Self = Self(252);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.SortedDictionary<K, V>.KeyCollection`.
    pub const SORTED_DICTIONARY_KEY_COLLECTION: Self = Self(253);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.SortedDictionary<K, V>.KeyCollection.Enumerator`.
    pub const SORTED_DICTIONARY_KEY_COLLECTION_ENUMERATOR: Self = Self(254);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.SortedDictionary<K, V>.ValueCollection`.
    pub const SORTED_DICTIONARY_VALUE_COLLECTION: Self = Self(255);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.SortedDictionary<K, V>.ValueCollection.Enumerator`.
    pub const SORTED_DICTIONARY_VALUE_COLLECTION_ENUMERATOR: Self = Self(256);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.SortedSet<T>`.
    pub const SORTED_SET: Self = Self(257);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.SortedSet<T>.Enumerator`.
    pub const SORTED_SET_ENUMERATOR: Self = Self(258);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.LinkedList<T>`.
    pub const LINKED_LIST: Self = Self(259);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.LinkedListNode<T>`.
    pub const LINKED_LIST_NODE: Self = Self(260);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.LinkedList<T>.Enumerator`.
    pub const LINKED_LIST_ENUMERATOR: Self = Self(261);
    /// Built-in runtime type identifier for open generic `System.Lazy<T>`.
    pub const LAZY_OF_T: Self = Self(262);
    /// Built-in runtime type identifier for `System.Threading.LazyThreadSafetyMode`.
    pub const LAZY_THREAD_SAFETY_MODE: Self = Self(263);
    /// Built-in runtime type identifier for `System.ArithmeticException`.
    pub const ARITHMETIC_EXCEPTION: Self = Self(264);
    /// Built-in runtime type identifier for `System.Numerics.Complex`.
    pub const COMPLEX: Self = Self(265);
    /// Built-in runtime type identifier for `System.Numerics.Vector2`.
    pub const VECTOR2: Self = Self(266);
    /// Built-in runtime type identifier for `System.Numerics.Vector3`.
    pub const VECTOR3: Self = Self(267);
    /// Built-in runtime type identifier for `System.Numerics.Vector4`.
    pub const VECTOR4: Self = Self(268);
    /// Built-in runtime type identifier for `System.Numerics.Matrix4x4`.
    pub const MATRIX4X4: Self = Self(269);
    /// Built-in runtime type identifier for `System.Numerics.Quaternion`.
    pub const QUATERNION: Self = Self(270);
    /// Built-in runtime type identifier for `System.Security.Cryptography.SHA384`.
    pub const SHA384: Self = Self(271);
    /// Built-in runtime type identifier for `System.Security.Cryptography.SHA512`.
    pub const SHA512: Self = Self(272);
    /// Built-in runtime type identifier for `System.Security.Cryptography.HMACSHA384`.
    pub const HMAC_SHA384: Self = Self(273);
    /// Built-in runtime type identifier for `System.Security.Cryptography.HMACSHA512`.
    pub const HMAC_SHA512: Self = Self(274);
    /// Built-in runtime type identifier for `System.Security.Cryptography.HashAlgorithmName`.
    pub const HASH_ALGORITHM_NAME: Self = Self(275);
    /// Built-in runtime type identifier for `System.Security.Cryptography.Rfc2898DeriveBytes`.
    pub const RFC2898_DERIVE_BYTES: Self = Self(276);
    /// Built-in runtime type identifier for `System.Security.Cryptography.HKDF`.
    pub const HKDF: Self = Self(277);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.OrderedDictionary<TKey, TValue>`.
    pub const ORDERED_DICTIONARY: Self = Self(278);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.OrderedDictionary<K, V>.Enumerator`.
    pub const ORDERED_DICTIONARY_ENUMERATOR: Self = Self(279);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.OrderedDictionary<K, V>.KeyCollection`.
    pub const ORDERED_DICTIONARY_KEY_COLLECTION: Self = Self(280);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.OrderedDictionary<K, V>.KeyCollection.Enumerator`.
    pub const ORDERED_DICTIONARY_KEY_COLLECTION_ENUMERATOR: Self = Self(281);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.OrderedDictionary<K, V>.ValueCollection`.
    pub const ORDERED_DICTIONARY_VALUE_COLLECTION: Self = Self(282);
    /// Built-in runtime type identifier for open generic `System.Collections.Generic.OrderedDictionary<K, V>.ValueCollection.Enumerator`.
    pub const ORDERED_DICTIONARY_VALUE_COLLECTION_ENUMERATOR: Self = Self(283);
    /// Built-in runtime type identifier for static class `System.Collections.Frozen.FrozenDictionary`.
    pub const FROZEN_DICTIONARY_STATIC: Self = Self(284);
    /// Built-in runtime type identifier for open generic `System.Collections.Frozen.FrozenDictionary<TKey, TValue>`.
    pub const FROZEN_DICTIONARY: Self = Self(285);
    /// Built-in runtime type identifier for open generic `System.Collections.Frozen.FrozenDictionary<K, V>.Enumerator`.
    pub const FROZEN_DICTIONARY_ENUMERATOR: Self = Self(286);
    /// Built-in runtime type identifier for static class `System.Collections.Frozen.FrozenSet`.
    pub const FROZEN_SET_STATIC: Self = Self(287);
    /// Built-in runtime type identifier for open generic `System.Collections.Frozen.FrozenSet<T>`.
    pub const FROZEN_SET: Self = Self(288);
    /// Built-in runtime type identifier for open generic `System.Collections.Frozen.FrozenSet<T>.Enumerator`.
    pub const FROZEN_SET_ENUMERATOR: Self = Self(289);
    /// Built-in runtime type identifier for static class `System.Buffers.SearchValues`.
    pub const SEARCH_VALUES_STATIC: Self = Self(290);
    /// Built-in runtime type identifier for open generic `System.Buffers.SearchValues<T>`.
    pub const SEARCH_VALUES_OF_T: Self = Self(291);
    /// Built-in runtime type identifier for `System.Threading.PeriodicTimer`.
    pub const PERIODIC_TIMER: Self = Self(292);
    /// Built-in runtime type identifier for `System.Diagnostics.ActivitySource`.
    pub const ACTIVITY_SOURCE: Self = Self(293);
    /// Built-in runtime type identifier for `System.Diagnostics.Activity`.
    pub const ACTIVITY: Self = Self(294);
    /// Built-in runtime type identifier for `System.Diagnostics.ActivityListener`.
    pub const ACTIVITY_LISTENER: Self = Self(295);
    /// Built-in runtime type identifier for `System.Diagnostics.ActivityEvent`.
    pub const ACTIVITY_EVENT: Self = Self(296);
    /// Built-in runtime type identifier for `System.Diagnostics.ActivityTraceId`.
    pub const ACTIVITY_TRACE_ID: Self = Self(297);
    /// Built-in runtime type identifier for `System.Diagnostics.ActivitySpanId`.
    pub const ACTIVITY_SPAN_ID: Self = Self(298);
    /// Built-in runtime type identifier for `System.Diagnostics.ActivityContext`.
    pub const ACTIVITY_CONTEXT: Self = Self(299);
    /// Built-in runtime type identifier for open generic `System.Diagnostics.ActivityCreationOptions<T>`.
    pub const ACTIVITY_CREATION_OPTIONS: Self = Self(300);
    /// Built-in runtime type identifier for `System.Diagnostics.ActivityKind`.
    pub const ACTIVITY_KIND: Self = Self(301);
    /// Built-in runtime type identifier for `System.Diagnostics.ActivityStatusCode`.
    pub const ACTIVITY_STATUS_CODE: Self = Self(302);
    /// Built-in runtime type identifier for `System.Diagnostics.ActivitySamplingResult`.
    pub const ACTIVITY_SAMPLING_RESULT: Self = Self(303);
    /// Built-in runtime type identifier for `System.Diagnostics.ActivityTraceFlags`.
    pub const ACTIVITY_TRACE_FLAGS: Self = Self(304);
    /// Built-in runtime type identifier for open generic `System.Diagnostics.SampleActivity<T>`.
    pub const SAMPLE_ACTIVITY: Self = Self(305);
    /// Built-in runtime type identifier for `System.Net.WebSockets.WebSocket`.
    pub const WEB_SOCKET: Self = Self(306);
    /// Built-in runtime type identifier for `System.Net.WebSockets.ClientWebSocket`.
    pub const CLIENT_WEB_SOCKET: Self = Self(307);
    /// Built-in runtime type identifier for `System.Net.WebSockets.WebSocketReceiveResult`.
    pub const WEB_SOCKET_RECEIVE_RESULT: Self = Self(308);
    /// Built-in runtime type identifier for `System.Net.WebSockets.WebSocketState`.
    pub const WEB_SOCKET_STATE: Self = Self(309);
    /// Built-in runtime type identifier for `System.Net.WebSockets.WebSocketMessageType`.
    pub const WEB_SOCKET_MESSAGE_TYPE: Self = Self(310);
    /// Built-in runtime type identifier for `System.Net.WebSockets.WebSocketCloseStatus`.
    pub const WEB_SOCKET_CLOSE_STATUS: Self = Self(311);
    /// Built-in runtime type identifier for `System.Net.WebSockets.WebSocketException`.
    pub const WEB_SOCKET_EXCEPTION: Self = Self(312);
    /// Built-in runtime type identifier for open generic `System.Collections.Concurrent.ConcurrentQueue<T>`.
    pub const CONCURRENT_QUEUE: Self = Self(313);
    /// Built-in runtime type identifier for open generic `System.Collections.Concurrent.ConcurrentBag<T>`.
    pub const CONCURRENT_BAG: Self = Self(314);
    /// Built-in runtime type identifier for open generic `System.Collections.Concurrent.BlockingCollection<T>`.
    pub const BLOCKING_COLLECTION: Self = Self(315);
    /// Built-in runtime type identifier for internal `BlockingCollection<T>.GetConsumingEnumerable` wrapper.
    pub const BLOCKING_COLLECTION_CONSUMING_ENUMERABLE: Self = Self(316);
    /// Built-in runtime type identifier for internal `BlockingCollection<T>` consuming enumerator.
    pub const BLOCKING_COLLECTION_CONSUMING_ENUMERATOR: Self = Self(317);
    /// Built-in runtime type identifier for `System.Text.CompositeFormat`.
    pub const COMPOSITE_FORMAT: Self = Self(318);
    /// Built-in runtime type identifier for `System.OutOfMemoryException`.
    pub const OUT_OF_MEMORY_EXCEPTION: Self = Self(319);
    /// Built-in runtime type identifier for `System.Diagnostics.Metrics.Meter`.
    pub const METER: Self = Self(320);
    /// Built-in runtime type identifier for `System.Diagnostics.Metrics.Instrument`.
    pub const INSTRUMENT: Self = Self(321);
    /// Built-in runtime type identifier for open generic `System.Diagnostics.Metrics.Instrument<T>`.
    pub const INSTRUMENT_OF_T: Self = Self(322);
    /// Built-in runtime type identifier for open generic `System.Diagnostics.Metrics.Counter<T>`.
    pub const COUNTER_OF_T: Self = Self(323);
    /// Built-in runtime type identifier for open generic `System.Diagnostics.Metrics.UpDownCounter<T>`.
    pub const UP_DOWN_COUNTER_OF_T: Self = Self(324);
    /// Built-in runtime type identifier for open generic `System.Diagnostics.Metrics.Histogram<T>`.
    pub const HISTOGRAM_OF_T: Self = Self(325);
    /// Built-in runtime type identifier for `System.Diagnostics.Metrics.MeterListener`.
    pub const METER_LISTENER: Self = Self(326);
    /// Built-in runtime type identifier for open generic `System.Diagnostics.Metrics.MeasurementCallback<T>`.
    pub const MEASUREMENT_CALLBACK: Self = Self(327);
    /// Built-in runtime type identifier for `System.TimeProvider`.
    pub const TIME_PROVIDER: Self = Self(328);
    /// Built-in runtime type identifier for static class `System.Net.Http.Json.HttpClientJsonExtensions`.
    pub const HTTP_CLIENT_JSON_EXTENSIONS: Self = Self(329);
    /// Built-in runtime type identifier for static class `System.Net.Http.Json.HttpContentJsonExtensions`.
    pub const HTTP_CONTENT_JSON_EXTENSIONS: Self = Self(330);
    /// Built-in runtime type identifier for `System.Net.Http.Json.JsonContent`.
    pub const JSON_CONTENT: Self = Self(331);
    /// Built-in runtime type identifier for `System.Net.Http.Headers.HttpContentHeaders`.
    pub const HTTP_CONTENT_HEADERS: Self = Self(332);
    /// Built-in runtime type identifier for `System.Net.Http.Headers.MediaTypeHeaderValue`.
    pub const MEDIA_TYPE_HEADER_VALUE: Self = Self(333);
    /// Built-in runtime type identifier for `System.Net.Http.StringContent`.
    pub const STRING_CONTENT: Self = Self(334);
    /// Built-in runtime type identifier for `System.Security.Cryptography.CryptographicException`.
    pub const CRYPTOGRAPHIC_EXCEPTION: Self = Self(335);
    /// Built-in runtime type identifier for `System.Security.Cryptography.AuthenticationTagMismatchException`.
    pub const AUTHENTICATION_TAG_MISMATCH_EXCEPTION: Self = Self(336);
    /// Built-in runtime type identifier for `System.Security.Cryptography.AesGcm`.
    pub const AES_GCM: Self = Self(337);
    /// Built-in runtime type identifier for `System.Security.Cryptography.KeySizes`.
    pub const KEY_SIZES: Self = Self(338);
    /// Built-in runtime type identifier for `System.Threading.Lock`.
    pub const THREADING_LOCK: Self = Self(339);
    /// Built-in runtime type identifier for `System.Threading.Lock+Scope`.
    pub const THREADING_LOCK_SCOPE: Self = Self(340);
    /// Built-in runtime type identifier for `System.Threading.ReaderWriterLockSlim`.
    pub const READER_WRITER_LOCK_SLIM: Self = Self(341);
    /// Built-in runtime type identifier for `System.Threading.LockRecursionPolicy`.
    pub const LOCK_RECURSION_POLICY: Self = Self(342);
    /// Built-in runtime type identifier for `System.Threading.LockRecursionException`.
    pub const LOCK_RECURSION_EXCEPTION: Self = Self(343);
    /// Built-in runtime type identifier for `System.Threading.CountdownEvent`.
    pub const COUNTDOWN_EVENT: Self = Self(344);
    /// Built-in runtime type identifier for `System.Security.Cryptography.ChaCha20Poly1305`.
    pub const CHACHA20_POLY1305: Self = Self(345);
    /// Built-in runtime type identifier for `System.Buffers.Text.Base64Url`.
    pub const BASE64_URL: Self = Self(346);
    /// Built-in runtime type identifier for `System.Text.Rune`.
    pub const RUNE: Self = Self(347);
    /// Built-in runtime type identifier for `System.Text.StringRuneEnumerator`.
    pub const STRING_RUNE_ENUMERATOR: Self = Self(348);
    /// Built-in runtime type identifier for `System.Buffers.OperationStatus`.
    pub const OPERATION_STATUS: Self = Self(349);
    /// Built-in runtime type identifier for `System.Text.Json.Nodes.JsonNode`.
    pub const JSON_NODE: Self = Self(350);
    /// Built-in runtime type identifier for `System.Text.Json.Nodes.JsonObject`.
    pub const JSON_OBJECT: Self = Self(351);
    /// Built-in runtime type identifier for `System.Text.Json.Nodes.JsonArray`.
    pub const JSON_ARRAY: Self = Self(352);
    /// Built-in runtime type identifier for `System.Text.Json.Nodes.JsonValue`.
    pub const JSON_VALUE: Self = Self(353);
    /// Built-in runtime type identifier for `System.Text.Json.Nodes.JsonNodeOptions`.
    pub const JSON_NODE_OPTIONS: Self = Self(354);
    /// Built-in runtime type identifier for `System.SequencePosition`.
    pub const SEQUENCE_POSITION: Self = Self(355);
    /// Built-in runtime type identifier for open generic `System.Buffers.ReadOnlySequence<T>`.
    pub const READONLY_SEQUENCE_OF_T: Self = Self(356);
    /// Built-in runtime type identifier for static class `System.Buffers.BuffersExtensions`.
    pub const BUFFERS_EXTENSIONS: Self = Self(357);
    /// Built-in runtime type identifier for open generic `System.Buffers.IBufferWriter<T>`.
    pub const IBUFFER_WRITER_OF_T: Self = Self(358);
    /// Built-in runtime type identifier for `System.IO.Pipelines.PipeOptions`.
    pub const PIPE_OPTIONS: Self = Self(359);
    /// Built-in runtime type identifier for `System.IO.Pipelines.Pipe`.
    pub const PIPE: Self = Self(360);
    /// Built-in runtime type identifier for `System.IO.Pipelines.PipeWriter`.
    pub const PIPE_WRITER: Self = Self(361);
    /// Built-in runtime type identifier for `System.IO.Pipelines.PipeReader`.
    pub const PIPE_READER: Self = Self(362);
    /// Built-in runtime type identifier for `System.IO.Pipelines.ReadResult`.
    pub const PIPE_READ_RESULT: Self = Self(363);
    /// Built-in runtime type identifier for `System.IO.Pipelines.FlushResult`.
    pub const PIPE_FLUSH_RESULT: Self = Self(364);
    /// Built-in runtime type identifier for `System.IO.Pipelines.PipeScheduler`.
    pub const PIPE_SCHEDULER: Self = Self(365);
    /// First runtime type identifier allocated for user-defined assembly `TypeDef` rows.
    pub const FIRST_USER_TYPE_ID: u32 = 366;

    /// Constructs a [`TypeId`] from a raw non-zero numeric identifier.
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw numeric identifier.
    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl fmt::Display for TypeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "type#{}", self.0)
    }
}

/// Opaque runtime handle referencing a managed method target (used by delegates and
/// `ldftn`/`ldvirtftn` function pointers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MethodHandle(u32);

impl MethodHandle {
    /// Constructs a [`MethodHandle`] from a raw 32-bit method identifier (typically a
    /// `MethodDef` metadata token).
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw 32-bit method identifier.
    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl fmt::Display for MethodHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "method#0x{:08X}", self.0)
    }
}

/// Opaque generational handle referencing a managed object inside [`crate::GcHeap`].
///
/// Pairing a slot index with a non-zero generation tag allows deterministic detection of
/// stale or dangling references after a slot is swept and reused without `unsafe` memory
/// access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GcRef {
    slot: u32,
    generation: u32,
}

impl GcRef {
    pub(crate) const fn new(slot: u32, generation: u32) -> Self {
        Self { slot, generation }
    }

    /// Returns the 0-based slot index within [`crate::GcHeap`].
    pub const fn slot(self) -> u32 {
        self.slot
    }

    /// Returns the non-zero generation tag of this handle.
    pub const fn generation(self) -> u32 {
        self.generation
    }

    /// Returns a deterministic 64-bit ordering key combining slot and generation.
    pub const fn order_key(self) -> u64 {
        ((self.slot as u64) << 32) | (self.generation as u64)
    }

    /// Encodes this handle into a non-zero 64-bit bit pattern (`(slot << 32) | generation`)
    /// suitable for storage inside native JIT stack slots and safepoint root buffers.
    pub const fn to_raw_u64(self) -> u64 {
        self.order_key()
    }

    /// Decodes a 64-bit bit pattern produced by [`Self::to_raw_u64`] back into a [`GcRef`].
    ///
    /// Returns `None` if the generation component (low 32 bits) is zero (including `0`,
    /// which represents a null managed reference).
    pub const fn from_raw_u64(raw: u64) -> Option<Self> {
        let generation = (raw & 0xFFFF_FFFF) as u32;
        if generation == 0 {
            return None;
        }
        let slot = (raw >> 32) as u32;
        Some(Self { slot, generation })
    }
}

impl fmt::Display for GcRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "gc#{}@g{}", self.slot, self.generation)
    }
}

/// Managed value stored in object fields, static storage, and array elements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ManagedValue {
    /// Null managed object reference (`null`).
    Null,
    /// 32-bit integer value (`int32`, `uint32`, `char`, `sbyte`, `byte`, `int16`, `uint16`).
    I32(i32),
    /// 64-bit integer value (`int64`, `uint64`, `nint`, `nuint`).
    I64(i64),
    /// 32-bit IEEE-754 single-precision float (`System.Single`), stored as raw bits.
    F32(u32),
    /// 64-bit IEEE-754 double-precision float (`System.Double`), stored as raw bits.
    F64(u64),
    /// Managed boolean value (`System.Boolean`).
    Bool(bool),
    /// Non-null managed object reference into [`crate::GcHeap`].
    Object(GcRef),
}

impl ManagedValue {
    /// Constructs a [`ManagedValue::F32`] from an IEEE-754 `f32`.
    pub const fn from_f32(v: f32) -> Self {
        Self::F32(v.to_bits())
    }

    /// Constructs a [`ManagedValue::F64`] from an IEEE-754 `f64`.
    pub const fn from_f64(v: f64) -> Self {
        Self::F64(v.to_bits())
    }

    /// Returns the `f32` value if this value is [`ManagedValue::F32`].
    pub const fn as_f32(self) -> Option<f32> {
        match self {
            Self::F32(bits) => Some(f32::from_bits(bits)),
            _ => None,
        }
    }

    /// Returns the `f64` value if this value is [`ManagedValue::F64`].
    pub const fn as_f64(self) -> Option<f64> {
        match self {
            Self::F64(bits) => Some(f64::from_bits(bits)),
            _ => None,
        }
    }

    /// Returns the referenced [`GcRef`] if this value is [`ManagedValue::Object`].
    pub const fn as_gc_ref(self) -> Option<GcRef> {
        match self {
            Self::Object(r) => Some(r),
            Self::Null
            | Self::I32(_)
            | Self::I64(_)
            | Self::F32(_)
            | Self::F64(_)
            | Self::Bool(_) => None,
        }
    }

    /// Returns `true` if this value is [`ManagedValue::Null`].
    pub const fn is_null(self) -> bool {
        matches!(self, Self::Null)
    }

    /// Returns `true` if this value is truthy under `ECMA-335` semantics.
    pub const fn is_truthy(self) -> bool {
        match self {
            Self::Null => false,
            Self::I32(v) => v != 0,
            Self::I64(v) => v != 0,
            Self::F32(bits) => (bits & 0x7FFF_FFFF) != 0,
            Self::F64(bits) => (bits & 0x7FFF_FFFF_FFFF_FFFF) != 0,
            Self::Bool(b) => b,
            Self::Object(_) => true,
        }
    }
}

impl fmt::Display for ManagedValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("null"),
            Self::I32(v) => write!(f, "i32({v})"),
            Self::I64(v) => write!(f, "i64({v})"),
            Self::F32(bits) => write!(f, "f32({})", f32::from_bits(*bits)),
            Self::F64(bits) => write!(f, "f64({})", f64::from_bits(*bits)),
            Self::Bool(b) => write!(f, "bool({b})"),
            Self::Object(r) => write!(f, "obj({r})"),
        }
    }
}

/// Element classification for zero-based 1D managed arrays (`T[]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArrayElementKind {
    /// `System.Boolean` (`bool[]`).
    Bool,
    /// Unsigned 8-bit integer element (`byte[]`).
    U8,
    /// Unsigned 16-bit integer / UTF-16 code unit element (`char[]`, `ushort[]`).
    U16,
    /// 32-bit integer element (`int[]`, `uint[]`, `short[]`, `sbyte[]`).
    I32,
    /// 64-bit integer element (`long[]`, `ulong[]`, `nint[]`, `nuint[]`).
    I64,
    /// 32-bit IEEE-754 floating-point element (`float[]`).
    F32,
    /// 64-bit IEEE-754 floating-point element (`double[]`).
    F64,
    /// `System.String` element (`string[]`).
    String,
    /// Reference class/object element (`object[]`, `MyClass[]`), carrying declared [`TypeId`].
    Object(TypeId),
}

impl ArrayElementKind {
    /// Returns the default zero/null [`ManagedValue`] for newly allocated array elements.
    pub const fn default_value(self) -> ManagedValue {
        match self {
            Self::Bool => ManagedValue::Bool(false),
            Self::U8 | Self::U16 | Self::I32 => ManagedValue::I32(0),
            Self::I64 => ManagedValue::I64(0),
            Self::F32 => ManagedValue::F32(0),
            Self::F64 => ManagedValue::F64(0),
            Self::String | Self::Object(_) => ManagedValue::Null,
        }
    }

    /// Returns `true` if array elements may hold [`ManagedValue::Object`] references.
    pub const fn is_reference(self) -> bool {
        matches!(self, Self::String | Self::Object(_))
    }
}

/// Lifecycle state of a managed `System.Threading.Tasks.Task` or `Task<T>` object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskState {
    /// Task has not yet completed.
    Pending,
    /// Task ran to completion without faulting or canceling.
    Completed,
    /// Task faulted with an unhandled managed exception.
    Faulted,
    /// Task transitioned to the canceled terminal state.
    Canceled,
}

/// Built-in string equality/ordering mode represented by `System.StringComparer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum StringComparerKind {
    /// Default runtime equality (`EqualityComparer<T>.Default`).
    #[default]
    Default,
    /// Case-sensitive ordinal (`StringComparer.Ordinal`).
    Ordinal,
    /// Case-insensitive ordinal (`StringComparer.OrdinalIgnoreCase`).
    OrdinalIgnoreCase,
}

/// Child node stored inside a managed `System.Xml.Linq.XElement` or `XDocument`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlChild {
    /// Child `System.Xml.Linq.XElement` handle (traced by GC).
    Element(GcRef),
    /// Plain XML text node.
    Text(String),
    /// XML CDATA section (`<![CDATA[...]]>`).
    CData(String),
    /// XML comment node (`<!--...-->`).
    Comment(String),
}

/// Built-in property naming policy represented by `System.Text.Json.JsonNamingPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JsonNamingPolicyKind {
    /// `JsonNamingPolicy.CamelCase`.
    CamelCase,
}

/// Active container frame tracked by `System.Text.Json.Utf8JsonWriter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonWriterContainer {
    /// Active JSON object (`{ ... }`) tracking number of emitted properties.
    Object {
        /// Number of properties emitted so far inside this object.
        count: usize,
    },
    /// Active JSON array (`[ ... ]`) tracking number of emitted elements.
    Array {
        /// Number of elements emitted so far inside this array.
        count: usize,
    },
}

/// Character encoding kind represented by `System.Text.Encoding`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EncodingKind {
    /// `System.Text.Encoding.UTF8` (UTF-8 without BOM by default).
    Utf8,
    /// `System.Text.Encoding.ASCII` (7-bit US-ASCII with `'?'` fallback).
    Ascii,
}

/// Backing destination for a managed `System.IO.StreamWriter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamWriterTarget {
    /// Writes into a GC-managed `System.IO.Stream` (`MemoryStream`, `GZipStream`, `DeflateStream`).
    MemoryStream {
        /// Target stream handle (traced by GC).
        stream: GcRef,
        /// Whether `Dispose()` leaves the underlying stream open.
        leave_open: bool,
    },
    /// Writes into an OS file at `path`.
    FilePath {
        /// Destination filesystem path.
        path: String,
    },
}

/// Arena node stored inside a parsed `System.Text.Json.JsonDocument`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonDomNode {
    /// Undefined sentinel node (`JsonValueKind.Undefined`).
    Undefined,
    /// JSON `null` (`JsonValueKind.Null`).
    Null,
    /// JSON `true` (`JsonValueKind.True`).
    True,
    /// JSON `false` (`JsonValueKind.False`).
    False,
    /// JSON number preserving exact raw lexeme (`JsonValueKind.Number`).
    Number {
        /// Original raw JSON number slice.
        raw: String,
    },
    /// JSON string preserving both unescaped value and exact raw lexeme (`JsonValueKind.String`).
    String {
        /// Unescaped string value.
        value: String,
        /// Original raw JSON string slice including quotes and escapes.
        raw: String,
    },
    /// JSON array preserving element arena indices and raw slice (`JsonValueKind.Array`).
    Array {
        /// Child element indices into the owning document's node arena.
        elements: Vec<usize>,
        /// Original raw JSON array slice.
        raw: String,
    },
    /// JSON object preserving property order, arena indices, and raw slice (`JsonValueKind.Object`).
    Object {
        /// Ordered `(name, value_node_index)` pairs.
        properties: Vec<(String, usize)>,
        /// Original raw JSON object slice.
        raw: String,
    },
}

/// Compression framing format for `System.IO.Compression` streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompressionStreamKind {
    /// RFC 1952 `System.IO.Compression.GZipStream`.
    GZip,
    /// Raw RFC 1951 `System.IO.Compression.DeflateStream`.
    Deflate,
}

/// Direction mode for `System.IO.Compression` streams (`System.IO.Compression.CompressionMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompressionModeKind {
    /// `CompressionMode.Decompress` (`0`).
    Decompress,
    /// `CompressionMode.Compress` (`1`).
    Compress,
}

/// Access mode for `System.IO.Compression.ZipArchive` (`System.IO.Compression.ZipArchiveMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ZipArchiveModeKind {
    /// `ZipArchiveMode.Read` (`0`).
    Read,
    /// `ZipArchiveMode.Create` (`1`).
    Create,
    /// `ZipArchiveMode.Update` (`2`).
    Update,
}

/// Lifecycle state of a managed `System.Lazy<T>` instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LazyState {
    /// Value has not been created yet.
    Uninitialized,
    /// A thread is currently executing the value factory or default constructor.
    Initializing,
    /// Value has been successfully created and published.
    Created,
    /// Value factory threw an exception that is cached under `ExecutionAndPublication` / `None`.
    Faulted,
}

/// Internal PRNG engine backing a managed `System.Random` instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RandomStateKind {
    /// Non-deterministic unseeded xoshiro256** generator (`new Random()`).
    Unseeded {
        /// 256-bit xoshiro state words.
        state: [u64; 4],
    },
    /// Deterministic `.NET`-compatible Knuth subtractive generator (`new Random(int seed)`).
    Seeded {
        /// 56-element subtractive generator table (indices `1..=55`).
        seed_array: Vec<i32>,
        /// Primary ring index (`1..=55`).
        inext: usize,
        /// Secondary ring index (`1..=55`).
        inextp: usize,
    },
    /// Thread-safe shared global `Random.Shared` instance.
    Shared,
}

/// Captured group data stored inside a `System.Text.RegularExpressions.Match` or
/// `GroupCollection`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegexGroupData {
    /// Whether this capturing group participated in the match.
    pub success: bool,
    /// Captured substring (`""` when `!success`).
    pub value: String,
    /// Starting UTF-16 code unit offset in the input string (`0` when `!success`).
    pub index: usize,
    /// Length in UTF-16 code units (`0` when `!success`).
    pub length: usize,
}

/// Safe, GC-rooted backing storage for `System.Span<T>` and `System.ReadOnlySpan<T>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpanBacking {
    /// Empty span (`Span<T>.Empty`, `default`, or constructed from `null`).
    Empty,
    /// Backed by a managed 1D array ([`HeapObject::Array`]).
    Array(GcRef),
    /// Backed by an immutable managed string ([`HeapObject::String`], UTF-16 code units).
    String(GcRef),
}

/// Pure-safe lookup storage for `System.Buffers.SearchValues<T>` (`char` and `byte`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchValuesKind {
    /// `SearchValues<byte>` backed by a 256-bit membership bitmap.
    Bytes {
        /// 256-bit membership table (`bitmap[b >> 6] & (1u64 << (b & 63)) != 0`).
        bitmap: [u64; 4],
    },
    /// `SearchValues<char>` backed by a 128-bit ASCII bitmap plus sorted non-ASCII UTF-16 table.
    Chars {
        /// 128-bit ASCII membership bitmap (`0..=127`).
        ascii_bitmap: [u64; 2],
        /// Sorted, deduplicated non-ASCII UTF-16 code units (`>= 128`).
        non_ascii: Vec<u16>,
    },
}

impl SearchValuesKind {
    /// Builds a `SearchValues<byte>` lookup table from `bytes`.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut bitmap = [0u64; 4];
        for &b in bytes {
            let idx = usize::from(b >> 6);
            bitmap[idx] |= 1u64 << (b & 63);
        }
        Self::Bytes { bitmap }
    }

    /// Builds a `SearchValues<char>` lookup table from UTF-16 code units.
    pub fn from_utf16(units: &[u16]) -> Self {
        let mut ascii_bitmap = [0u64; 2];
        let mut non_ascii = Vec::new();
        for &u in units {
            if u < 128 {
                let idx = usize::from(u >> 6);
                ascii_bitmap[idx] |= 1u64 << (u & 63);
            } else {
                non_ascii.push(u);
            }
        }
        non_ascii.sort_unstable();
        non_ascii.dedup();
        Self::Chars {
            ascii_bitmap,
            non_ascii,
        }
    }

    /// Returns `true` if `b` is present in this `SearchValues<byte>` table.
    pub const fn contains_byte(&self, b: u8) -> bool {
        match self {
            Self::Bytes { bitmap } => {
                let idx = (b >> 6) as usize;
                ((bitmap[idx] >> (b & 63)) & 1) != 0
            }
            Self::Chars { .. } => false,
        }
    }

    /// Returns `true` if UTF-16 code unit `unit` is present in this `SearchValues<char>` table.
    pub fn contains_char(&self, unit: u16) -> bool {
        match self {
            Self::Chars {
                ascii_bitmap,
                non_ascii,
            } => {
                if unit < 128 {
                    let idx = usize::from(unit >> 6);
                    ((ascii_bitmap[idx] >> (unit & 63)) & 1) != 0
                } else {
                    non_ascii.binary_search(&unit).is_ok()
                }
            }
            Self::Bytes { .. } => false,
        }
    }

    /// Returns `true` if `mv` (`ManagedValue::I32` byte or UTF-16 char) is contained in this table.
    pub fn contains_managed(&self, mv: ManagedValue) -> bool {
        let ManagedValue::I32(v) = mv else {
            return false;
        };
        match self {
            Self::Bytes { .. } => {
                let b = (v & 0xFF).to_le_bytes()[0];
                self.contains_byte(b)
            }
            Self::Chars { .. } => {
                let bytes = (v & 0xFFFF).to_le_bytes();
                let unit = u16::from_le_bytes([bytes[0], bytes[1]]);
                self.contains_char(unit)
            }
        }
    }
}

/// Single sort criterion for `Order`, `OrderDescending`, `OrderBy`, `OrderByDescending`,
/// `ThenBy`, and `ThenByDescending`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrderKeySpec {
    /// Optional key selector delegate (`None` for identity sort in `Order` / `OrderDescending`).
    pub selector: Option<GcRef>,
    /// `true` for descending order, `false` for ascending order.
    pub descending: bool,
    /// Optional `IComparer<TKey>` handle (`None` for `Comparer<TKey>.Default`).
    pub comparer: Option<GcRef>,
}

/// Deferred `System.Linq.Enumerable` sequence representation on [`crate::GcHeap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinqSequenceKind {
    /// `Enumerable.Range(start, count)`.
    Range {
        /// Starting integer value.
        start: i32,
        /// Number of sequential integers to yield.
        count: usize,
    },
    /// `Enumerable.Repeat<T>(element, count)`.
    Repeat {
        /// Repeated element value.
        element: ManagedValue,
        /// Number of repetitions.
        count: usize,
    },
    /// `Enumerable.Empty<T>()`.
    Empty,
    /// `source.Where(predicate)`.
    Where {
        /// Upstream `IEnumerable<T>` handle.
        source: GcRef,
        /// Filter delegate (`Func<T, bool>` or `Func<T, int, bool>`).
        predicate: GcRef,
        /// Whether `predicate` accepts `(item, index)`.
        indexed: bool,
    },
    /// `source.Select(selector)`.
    Select {
        /// Upstream `IEnumerable<T>` handle.
        source: GcRef,
        /// Projection delegate (`Func<T, U>` or `Func<T, int, U>`).
        selector: GcRef,
        /// Whether `selector` accepts `(item, index)`.
        indexed: bool,
    },
    /// `source.SelectMany(collectionSelector[, resultSelector])`.
    SelectMany {
        /// Upstream `IEnumerable<T>` handle.
        source: GcRef,
        /// Delegate returning inner `IEnumerable<TCollection>` per outer element.
        collection_selector: GcRef,
        /// Optional result selector delegate `(outer, inner) => result`.
        result_selector: Option<GcRef>,
    },
    /// `source.Take(count)`.
    Take {
        /// Upstream `IEnumerable<T>` handle.
        source: GcRef,
        /// Maximum elements to yield.
        count: usize,
    },
    /// `source.Skip(count)`.
    Skip {
        /// Upstream `IEnumerable<T>` handle.
        source: GcRef,
        /// Number of leading elements to discard.
        count: usize,
    },
    /// `source.Distinct([comparer])`.
    Distinct {
        /// Upstream `IEnumerable<T>` handle.
        source: GcRef,
        /// Optional `IEqualityComparer<T>` handle (`StringComparer`, etc.).
        comparer: Option<GcRef>,
    },
    /// `source.Reverse()`.
    Reverse {
        /// Upstream `IEnumerable<T>` handle.
        source: GcRef,
    },
    /// `source.OrderBy(...)` / `OrderByDescending(...)` / `Order()` / `OrderDescending()`
    /// (plus chained `ThenBy*`).
    OrderBy {
        /// Upstream `IEnumerable<T>` handle.
        source: GcRef,
        /// Ordered list of sort criteria.
        keys: Vec<OrderKeySpec>,
    },
    /// `first.Concat(second)`.
    Concat {
        /// First upstream `IEnumerable<T>` handle.
        first: GcRef,
        /// Second upstream `IEnumerable<T>` handle.
        second: GcRef,
    },
    /// `source.Chunk(size)`.
    Chunk {
        /// Upstream `IEnumerable<T>` handle.
        source: GcRef,
        /// Positive chunk size (`size > 0`).
        size: usize,
        /// Array element classification for allocated chunk `T[]` arrays.
        elem_kind: ArrayElementKind,
    },
    /// `source.DistinctBy(keySelector[, comparer])`.
    DistinctBy {
        /// Upstream `IEnumerable<TSource>` handle.
        source: GcRef,
        /// Key selector delegate `Func<TSource, TKey>`.
        key_selector: GcRef,
        /// Optional `IEqualityComparer<TKey>` handle.
        comparer: Option<GcRef>,
    },
    /// `first.ExceptBy(second, keySelector[, comparer])`.
    ExceptBy {
        /// First upstream `IEnumerable<TSource>` handle.
        first: GcRef,
        /// Second upstream `IEnumerable<TKey>` exclusion key sequence.
        second: GcRef,
        /// Key selector delegate `Func<TSource, TKey>`.
        key_selector: GcRef,
        /// Optional `IEqualityComparer<TKey>` handle.
        comparer: Option<GcRef>,
    },
    /// `first.IntersectBy(second, keySelector[, comparer])`.
    IntersectBy {
        /// First upstream `IEnumerable<TSource>` handle.
        first: GcRef,
        /// Second upstream `IEnumerable<TKey>` inclusion key sequence.
        second: GcRef,
        /// Key selector delegate `Func<TSource, TKey>`.
        key_selector: GcRef,
        /// Optional `IEqualityComparer<TKey>` handle.
        comparer: Option<GcRef>,
    },
    /// `source.CountBy(keySelector[, comparer])`.
    CountBy {
        /// Upstream `IEnumerable<TSource>` handle.
        source: GcRef,
        /// Key selector delegate `Func<TSource, TKey>`.
        key_selector: GcRef,
        /// Optional `IEqualityComparer<TKey>` handle.
        comparer: Option<GcRef>,
        /// Closed `KeyValuePair<TKey, int>` runtime [`TypeId`].
        kvp_type_id: TypeId,
    },
    /// `source.AggregateBy(keySelector, seed | seedSelector, func[, comparer])`.
    AggregateBy {
        /// Upstream `IEnumerable<TSource>` handle.
        source: GcRef,
        /// Key selector delegate `Func<TSource, TKey>`.
        key_selector: GcRef,
        /// Static seed value (used when `seed_selector` is `None`).
        seed_value: ManagedValue,
        /// Optional seed factory delegate `Func<TKey, TAccumulate>`.
        seed_selector: Option<GcRef>,
        /// Accumulator delegate `Func<TAccumulate, TSource, TAccumulate>`.
        func: GcRef,
        /// Optional `IEqualityComparer<TKey>` handle.
        comparer: Option<GcRef>,
        /// Closed `KeyValuePair<TKey, TAccumulate>` runtime [`TypeId`].
        kvp_type_id: TypeId,
    },
    /// `source.Index()` yielding `ValueTuple<int, TSource>`.
    Index {
        /// Upstream `IEnumerable<TSource>` handle.
        source: GcRef,
        /// Closed `ValueTuple<int, TSource>` runtime [`TypeId`].
        tuple_type_id: TypeId,
    },
    /// `source.Take(Range)`.
    TakeRange {
        /// Upstream `IEnumerable<T>` handle.
        source: GcRef,
        /// Range start value.
        start_value: i32,
        /// Whether range start is from end.
        start_from_end: bool,
        /// Range end value.
        end_value: i32,
        /// Whether range end is from end.
        end_from_end: bool,
    },
    /// `Dictionary<K, V>.Keys` live collection view.
    DictionaryKeys {
        /// Backing `Dictionary<K, V>` handle.
        dict: GcRef,
    },
    /// `Dictionary<K, V>.Values` live collection view.
    DictionaryValues {
        /// Backing `Dictionary<K, V>` handle.
        dict: GcRef,
    },
}

/// Active deferred LINQ operator enumerator state stored on [`crate::GcHeap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinqEnumeratorState {
    /// Active `Where` enumerator.
    Where {
        /// Upstream enumerator handle.
        source_enum: GcRef,
        /// Filter delegate.
        predicate: GcRef,
        /// Whether `predicate` takes `(item, index)`.
        indexed: bool,
        /// Current 0-based upstream index.
        index: i32,
        /// Most recently matched element.
        current: ManagedValue,
        /// Terminal flag.
        done: bool,
    },
    /// Active `Select` enumerator.
    Select {
        /// Upstream enumerator handle.
        source_enum: GcRef,
        /// Projection delegate.
        selector: GcRef,
        /// Whether `selector` takes `(item, index)`.
        indexed: bool,
        /// Current 0-based upstream index.
        index: i32,
        /// Most recently projected element.
        current: ManagedValue,
        /// Terminal flag.
        done: bool,
    },
    /// Active `SelectMany` enumerator.
    SelectMany {
        /// Outer upstream enumerator handle.
        outer_enum: GcRef,
        /// Active inner enumerator handle, if any.
        inner_enum: Option<GcRef>,
        /// Collection selector delegate.
        collection_selector: GcRef,
        /// Optional result selector delegate.
        result_selector: Option<GcRef>,
        /// Most recent outer element (used when `result_selector` is present).
        outer_current: ManagedValue,
        /// Most recently yielded element.
        current: ManagedValue,
        /// Terminal flag.
        done: bool,
    },
    /// Active `Take` enumerator.
    Take {
        /// Upstream enumerator handle (`None` when `remaining == 0` or disposed).
        source_enum: Option<GcRef>,
        /// Remaining elements allowed to be yielded.
        remaining: usize,
        /// Most recently yielded element.
        current: ManagedValue,
        /// Terminal flag.
        done: bool,
    },
    /// Active `Skip` enumerator.
    Skip {
        /// Upstream enumerator handle.
        source_enum: GcRef,
        /// Remaining elements to discard before yielding.
        remaining_to_skip: usize,
        /// Most recently yielded element.
        current: ManagedValue,
        /// Terminal flag.
        done: bool,
    },
    /// Active `Distinct` enumerator.
    Distinct {
        /// Upstream enumerator handle.
        source_enum: GcRef,
        /// Optional `IEqualityComparer<T>` handle (`StringComparer`, etc.).
        comparer: Option<GcRef>,
        /// Already-yielded unique elements.
        seen: Vec<ManagedValue>,
        /// Most recently yielded element.
        current: ManagedValue,
        /// Terminal flag.
        done: bool,
    },
    /// Active `Reverse` enumerator (materializes lazily on first `MoveNext()`).
    Reverse {
        /// Upstream `IEnumerable<T>` handle.
        source: GcRef,
        /// Reversed element buffer once materialized.
        buffer: Option<Vec<ManagedValue>>,
        /// Cursor index inside `buffer`.
        index: usize,
        /// Most recently yielded element.
        current: ManagedValue,
        /// Terminal flag.
        done: bool,
    },
    /// Active `OrderBy` / `OrderByDescending` / `Order` / `OrderDescending` enumerator
    /// (materializes lazily on first `MoveNext()`).
    OrderBy {
        /// Upstream `IEnumerable<T>` handle.
        source: GcRef,
        /// Ordered list of sort criteria.
        keys: Vec<OrderKeySpec>,
        /// Stable-sorted element buffer once materialized.
        buffer: Option<Vec<ManagedValue>>,
        /// Cursor index inside `buffer`.
        index: usize,
        /// Most recently yielded element.
        current: ManagedValue,
        /// Terminal flag.
        done: bool,
    },
    /// Active `Concat` enumerator.
    Concat {
        /// Active enumerator for the first sequence (`None` once exhausted).
        first_enum: Option<GcRef>,
        /// Deferred second `IEnumerable<T>` handle.
        second_seq: GcRef,
        /// Active enumerator for the second sequence once opened.
        second_enum: Option<GcRef>,
        /// Most recently yielded element.
        current: ManagedValue,
        /// Terminal flag.
        done: bool,
    },
    /// Active streaming `Chunk(size)` enumerator.
    Chunk {
        /// Upstream enumerator handle.
        source_enum: GcRef,
        /// Positive chunk size (`size > 0`).
        size: usize,
        /// Array element classification for allocated chunk `T[]` arrays.
        elem_kind: ArrayElementKind,
        /// Most recently yielded chunk array (`ManagedValue::Object`).
        current: ManagedValue,
        /// Terminal flag.
        done: bool,
    },
    /// Active streaming `DistinctBy` enumerator.
    DistinctBy {
        /// Upstream enumerator handle.
        source_enum: GcRef,
        /// Key selector delegate `Func<TSource, TKey>`.
        key_selector: GcRef,
        /// Optional `IEqualityComparer<TKey>` handle.
        comparer: Option<GcRef>,
        /// Already-seen distinct keys.
        seen_keys: Vec<ManagedValue>,
        /// Most recently yielded element.
        current: ManagedValue,
        /// Terminal flag.
        done: bool,
    },
    /// Active `ExceptBy` enumerator (lazily materializes `second` keys on first `MoveNext`).
    ExceptBy {
        /// First upstream sequence handle.
        first: GcRef,
        /// Opened enumerator over `first` once initialized.
        first_enum: Option<GcRef>,
        /// Second upstream key sequence handle.
        second: GcRef,
        /// Key selector delegate `Func<TSource, TKey>`.
        key_selector: GcRef,
        /// Optional `IEqualityComparer<TKey>` handle.
        comparer: Option<GcRef>,
        /// Materialized excluded/already-yielded key set once initialized.
        excluded_keys: Option<Vec<ManagedValue>>,
        /// Most recently yielded element.
        current: ManagedValue,
        /// Terminal flag.
        done: bool,
    },
    /// Active `IntersectBy` enumerator (lazily materializes `second` keys on first `MoveNext`).
    IntersectBy {
        /// First upstream sequence handle.
        first: GcRef,
        /// Opened enumerator over `first` once initialized.
        first_enum: Option<GcRef>,
        /// Second upstream key sequence handle.
        second: GcRef,
        /// Key selector delegate `Func<TSource, TKey>`.
        key_selector: GcRef,
        /// Optional `IEqualityComparer<TKey>` handle.
        comparer: Option<GcRef>,
        /// Remaining allowed key set (each matched key is removed upon yielding).
        allowed_keys: Option<Vec<ManagedValue>>,
        /// Most recently yielded element.
        current: ManagedValue,
        /// Terminal flag.
        done: bool,
    },
    /// Active `CountBy` enumerator (lazily aggregates counts on first `MoveNext`).
    CountBy {
        /// Upstream `IEnumerable<TSource>` handle.
        source: GcRef,
        /// Key selector delegate `Func<TSource, TKey>`.
        key_selector: GcRef,
        /// Optional `IEqualityComparer<TKey>` handle.
        comparer: Option<GcRef>,
        /// Closed `KeyValuePair<TKey, int>` runtime [`TypeId`].
        kvp_type_id: TypeId,
        /// First-seen ordered `(key, count)` groups once materialized.
        buffer: Option<Vec<(ManagedValue, i32)>>,
        /// Cursor index inside `buffer`.
        index: usize,
        /// Most recently yielded `KeyValuePair<TKey, int>`.
        current: ManagedValue,
        /// Terminal flag.
        done: bool,
    },
    /// Active `AggregateBy` enumerator (lazily aggregates groups on first `MoveNext`).
    AggregateBy {
        /// Upstream `IEnumerable<TSource>` handle.
        source: GcRef,
        /// Key selector delegate `Func<TSource, TKey>`.
        key_selector: GcRef,
        /// Static seed value (used when `seed_selector` is `None`).
        seed_value: ManagedValue,
        /// Optional seed factory delegate `Func<TKey, TAccumulate>`.
        seed_selector: Option<GcRef>,
        /// Accumulator delegate `Func<TAccumulate, TSource, TAccumulate>`.
        func: GcRef,
        /// Optional `IEqualityComparer<TKey>` handle.
        comparer: Option<GcRef>,
        /// Closed `KeyValuePair<TKey, TAccumulate>` runtime [`TypeId`].
        kvp_type_id: TypeId,
        /// First-seen ordered `(key, accumulate)` groups once materialized.
        buffer: Option<Vec<(ManagedValue, ManagedValue)>>,
        /// Cursor index inside `buffer`.
        index: usize,
        /// Most recently yielded `KeyValuePair<TKey, TAccumulate>`.
        current: ManagedValue,
        /// Terminal flag.
        done: bool,
    },
    /// Active streaming `Index()` enumerator yielding `ValueTuple<int, TSource>`.
    Index {
        /// Upstream enumerator handle.
        source_enum: GcRef,
        /// Closed `ValueTuple<int, TSource>` runtime [`TypeId`].
        tuple_type_id: TypeId,
        /// Next 0-based index to emit.
        next_index: i32,
        /// Most recently yielded `ValueTuple<int, TSource>`.
        current: ManagedValue,
        /// Terminal flag.
        done: bool,
    },
    /// Active `Take(Range)` enumerator (materializes lazily on first `MoveNext`).
    TakeRange {
        /// Upstream `IEnumerable<T>` handle.
        source: GcRef,
        /// Range start value.
        start_value: i32,
        /// Whether range start is from end.
        start_from_end: bool,
        /// Range end value.
        end_value: i32,
        /// Whether range end is from end.
        end_from_end: bool,
        /// Sliced element buffer once materialized.
        buffer: Option<Vec<ManagedValue>>,
        /// Cursor index inside `buffer`.
        index: usize,
        /// Most recently yielded element.
        current: ManagedValue,
        /// Terminal flag.
        done: bool,
    },
}

/// Built-in managed enumerator state stored on [`crate::GcHeap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnumeratorKind {
    /// Enumerator over a `HeapObject::List` or `HeapObject::Array`.
    Collection {
        /// Backing array or list handle.
        source: GcRef,
        /// Next element index to read.
        index: usize,
        /// Most recently read element.
        current: ManagedValue,
    },
    /// Enumerator over `HeapObject::Dictionary` yielding `KeyValuePair<K, V>`.
    Dictionary {
        /// Backing dictionary handle.
        dict: GcRef,
        /// Closed `KeyValuePair<K, V>` runtime [`TypeId`].
        kvp_type_id: TypeId,
        /// Next entry index to read.
        index: usize,
        /// Most recently allocated `KeyValuePair<K, V>` instance.
        current: ManagedValue,
    },
    /// Enumerator over `Dictionary<K, V>.Keys` or `Dictionary<K, V>.Values`.
    DictionaryProjection {
        /// Backing dictionary handle.
        dict: GcRef,
        /// `false` for keys, `true` for values.
        is_values: bool,
        /// Next entry index to read.
        index: usize,
        /// Most recently read key or value.
        current: ManagedValue,
    },
    /// `System.CharEnumerator` / `IEnumerator<char>` over `HeapObject::String`.
    StringChars {
        /// Backing string handle.
        string_ref: GcRef,
        /// Next UTF-16 code unit index to read.
        index: usize,
        /// Most recently read UTF-16 code unit (`ManagedValue::I32`).
        current: ManagedValue,
    },
    /// `Span<T>.Enumerator` / `ReadOnlySpan<T>.Enumerator`.
    Span {
        /// Backing storage of the span.
        backing: SpanBacking,
        /// Base offset within the backing storage.
        offset: usize,
        /// Element count of the span.
        length: usize,
        /// Signed cursor (`-1` before first `MoveNext()`).
        cursor: isize,
    },
    /// Streaming `Enumerable.Range(start, count)` enumerator.
    Range {
        /// Next integer value to yield.
        next_val: i32,
        /// Remaining count to yield.
        remaining: usize,
        /// Most recently yielded value (`ManagedValue::I32`).
        current: ManagedValue,
    },
    /// Streaming `Enumerable.Repeat<T>(element, count)` enumerator.
    Repeat {
        /// Element to yield on each step.
        element: ManagedValue,
        /// Remaining repetitions.
        remaining: usize,
        /// Most recently yielded value.
        current: ManagedValue,
    },
    /// `Enumerable.Empty<T>()` enumerator.
    Empty,
    /// Snapshot enumerator over materialized items (used for `GroupCollection` and safe snapshots).
    Snapshot {
        /// Snapshot items traced by GC.
        items: Vec<ManagedValue>,
        /// Next element index to read.
        index: usize,
        /// Most recently read item.
        current: ManagedValue,
    },
    /// Snapshot enumerator yielding `KeyValuePair<K, V>` entries (used by `ConcurrentDictionary<K, V>`).
    SnapshotKvp {
        /// Snapshot `(key, value)` entries traced by GC.
        entries: Vec<(ManagedValue, ManagedValue)>,
        /// Closed `KeyValuePair<K, V>` runtime [`TypeId`].
        kvp_type_id: TypeId,
        /// Next entry index to read.
        index: usize,
        /// Most recently allocated `KeyValuePair<K, V>` instance.
        current: ManagedValue,
    },
    /// Enumerator over a doubly-linked `HeapObject::LinkedList`.
    LinkedList {
        /// Next `HeapObject::LinkedListNode` handle to visit (`None` at end).
        next_node: Option<GcRef>,
        /// Most recently read node value.
        current: ManagedValue,
    },
    /// Consuming blocking enumerator returned by `BlockingCollection<T>.GetConsumingEnumerable()`.
    BlockingCollectionConsuming {
        /// Backing `HeapObject::BlockingCollection` handle (traced by GC).
        bc_ref: GcRef,
        /// Optional `CancellationTokenSource` handle (traced by GC).
        cts_ref: Option<GcRef>,
        /// `true` if created from a pre-canceled token (`new CancellationToken(true)`).
        always_canceled: bool,
        /// Most recently consumed element.
        current: ManagedValue,
    },
    /// Deferred `System.Linq.Enumerable` operator enumerator.
    LinqOperator(Box<LinqEnumeratorState>),
}

/// Contiguous element storage backing a [`HeapObject::Array`].
///
/// `U8`, `I32`, `I64`, `F32`, and `F64` arrays store packed native primitive elements (`Vec<u8>`,
/// `Vec<i32>`, `Vec<i64>`, `Vec<u32>`, `Vec<u64>`) so JIT fast-path loops can read and write
/// elements directly via x86-64/SSE2 indexed memory operands (`[base + idx]`, `[base + idx*4]`,
/// `[base + idx*8]`) while preserving exact `Eq` semantics, IEEE-754 bit patterns, and O(1) GC
/// tracing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArrayStorage {
    /// Packed unsigned 8-bit integer elements (`byte[]`).
    U8(Vec<u8>),
    /// Packed unsigned 16-bit integer / UTF-16 code unit elements (`char[]`, `ushort[]`).
    U16(Vec<u16>),
    /// Packed 32-bit integer elements (`int[]`, `uint[]`, `short[]`, `sbyte[]`, etc.).
    I32(Vec<i32>),
    /// Packed 64-bit integer elements (`long[]`, `ulong[]`, `nint[]`, `nuint[]`).
    I64(Vec<i64>),
    /// Packed 32-bit IEEE-754 single-precision float bit patterns (`float[]`).
    F32(Vec<u32>),
    /// Packed 64-bit IEEE-754 double-precision float bit patterns (`double[]`).
    F64(Vec<u64>),
    /// General tagged managed values (`bool[]`, `string[]`, `object[]`, `T[]`).
    Generic(Vec<ManagedValue>),
}

impl ArrayElementKind {
    /// Returns the per-element storage size in bytes for this array element kind.
    pub const fn element_byte_size(self) -> usize {
        match self {
            Self::U8 => 1,
            Self::U16 => 2,
            Self::I32 | Self::F32 => 4,
            Self::I64 | Self::F64 => 8,
            Self::Bool | Self::String | Self::Object(_) => size_of::<ManagedValue>(),
        }
    }
}

fn try_alloc_default_vec<T: Clone>(val: T, len: usize) -> forge_foundation::Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| {
        forge_foundation::ForgeError::runtime(
            503,
            format!("managed array allocation failed to reserve {len} elements"),
        )
    })?;
    v.resize(len, val);
    Ok(v)
}

impl ArrayStorage {
    /// Creates zero/default-initialized storage for `element_kind` and `length`.
    pub fn with_default(element_kind: ArrayElementKind, length: usize) -> Self {
        match element_kind {
            ArrayElementKind::U8 => Self::U8(vec![0u8; length]),
            ArrayElementKind::U16 => Self::U16(vec![0u16; length]),
            ArrayElementKind::I32 => Self::I32(vec![0i32; length]),
            ArrayElementKind::I64 => Self::I64(vec![0i64; length]),
            ArrayElementKind::F32 => Self::F32(vec![0u32; length]),
            ArrayElementKind::F64 => Self::F64(vec![0u64; length]),
            ArrayElementKind::Bool | ArrayElementKind::String | ArrayElementKind::Object(_) => {
                Self::Generic(vec![element_kind.default_value(); length])
            }
        }
    }

    /// Fallibly creates zero/default-initialized storage for `element_kind` and `length`
    /// using [`Vec::try_reserve_exact`] so oversized allocations return a structured runtime
    /// error instead of aborting the host process.
    ///
    /// # Errors
    ///
    /// Returns a [`forge_foundation::ForgeError`] if the underlying buffer reservation fails.
    pub fn try_with_default(
        element_kind: ArrayElementKind,
        length: usize,
    ) -> forge_foundation::Result<Self> {
        match element_kind {
            ArrayElementKind::U8 => Ok(Self::U8(try_alloc_default_vec(0u8, length)?)),
            ArrayElementKind::U16 => Ok(Self::U16(try_alloc_default_vec(0u16, length)?)),
            ArrayElementKind::I32 => Ok(Self::I32(try_alloc_default_vec(0i32, length)?)),
            ArrayElementKind::I64 => Ok(Self::I64(try_alloc_default_vec(0i64, length)?)),
            ArrayElementKind::F32 => Ok(Self::F32(try_alloc_default_vec(0u32, length)?)),
            ArrayElementKind::F64 => Ok(Self::F64(try_alloc_default_vec(0u64, length)?)),
            ArrayElementKind::Bool | ArrayElementKind::String | ArrayElementKind::Object(_) => Ok(
                Self::Generic(try_alloc_default_vec(element_kind.default_value(), length)?),
            ),
        }
    }

    /// Returns the storage size in bytes of the element payload buffer.
    pub const fn byte_len(&self) -> usize {
        match self {
            Self::U8(v) => v.len(),
            Self::U16(v) => v.len().saturating_mul(2),
            Self::I32(v) => v.len().saturating_mul(4),
            Self::I64(v) => v.len().saturating_mul(8),
            Self::F32(v) => v.len().saturating_mul(4),
            Self::F64(v) => v.len().saturating_mul(8),
            Self::Generic(v) => v.len().saturating_mul(size_of::<ManagedValue>()),
        }
    }

    /// Creates storage from a `Vec<ManagedValue>`, packing `U8`/`I32`/`I64`/`F32`/`F64` arrays
    /// into contiguous primitive buffers when every element matches `element_kind`.
    pub fn from_managed(element_kind: ArrayElementKind, elements: Vec<ManagedValue>) -> Self {
        match element_kind {
            ArrayElementKind::U8 => {
                let mut packed = Vec::with_capacity(elements.len());
                for &v in &elements {
                    match v {
                        ManagedValue::I32(x) => packed.push(x.to_le_bytes()[0]),
                        ManagedValue::Bool(b) => packed.push(u8::from(b)),
                        _ => return Self::Generic(elements),
                    }
                }
                Self::U8(packed)
            }
            ArrayElementKind::U16 => {
                let mut packed = Vec::with_capacity(elements.len());
                for &v in &elements {
                    match v {
                        ManagedValue::I32(x) => {
                            let b = x.to_le_bytes();
                            packed.push(u16::from_le_bytes([b[0], b[1]]));
                        }
                        ManagedValue::Bool(b) => packed.push(u16::from(b)),
                        _ => return Self::Generic(elements),
                    }
                }
                Self::U16(packed)
            }
            ArrayElementKind::I32 => {
                let mut packed = Vec::with_capacity(elements.len());
                for &v in &elements {
                    match v {
                        ManagedValue::I32(x) => packed.push(x),
                        ManagedValue::Bool(b) => packed.push(i32::from(b)),
                        _ => return Self::Generic(elements),
                    }
                }
                Self::I32(packed)
            }
            ArrayElementKind::I64 => {
                let mut packed = Vec::with_capacity(elements.len());
                for &v in &elements {
                    match v {
                        ManagedValue::I64(x) => packed.push(x),
                        _ => return Self::Generic(elements),
                    }
                }
                Self::I64(packed)
            }
            ArrayElementKind::F32 => {
                let mut packed = Vec::with_capacity(elements.len());
                for &v in &elements {
                    match v {
                        ManagedValue::F32(bits) => packed.push(bits),
                        _ => return Self::Generic(elements),
                    }
                }
                Self::F32(packed)
            }
            ArrayElementKind::F64 => {
                let mut packed = Vec::with_capacity(elements.len());
                for &v in &elements {
                    match v {
                        ManagedValue::F64(bits) => packed.push(bits),
                        _ => return Self::Generic(elements),
                    }
                }
                Self::F64(packed)
            }
            ArrayElementKind::Bool | ArrayElementKind::String | ArrayElementKind::Object(_) => {
                Self::Generic(elements)
            }
        }
    }

    /// Returns the number of elements in this array storage.
    pub const fn len(&self) -> usize {
        match self {
            Self::U8(v) => v.len(),
            Self::U16(v) => v.len(),
            Self::I32(v) => v.len(),
            Self::I64(v) => v.len(),
            Self::F32(v) => v.len(),
            Self::F64(v) => v.len(),
            Self::Generic(v) => v.len(),
        }
    }

    /// Returns `true` if this array has zero elements.
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the element at `index` as a [`ManagedValue`], or `None` if out of bounds.
    pub fn get(&self, index: usize) -> Option<ManagedValue> {
        match self {
            Self::U8(v) => v
                .get(index)
                .copied()
                .map(|b| ManagedValue::I32(i32::from(b))),
            Self::U16(v) => v
                .get(index)
                .copied()
                .map(|u| ManagedValue::I32(i32::from(u))),
            Self::I32(v) => v.get(index).copied().map(ManagedValue::I32),
            Self::I64(v) => v.get(index).copied().map(ManagedValue::I64),
            Self::F32(v) => v.get(index).copied().map(ManagedValue::F32),
            Self::F64(v) => v.get(index).copied().map(ManagedValue::F64),
            Self::Generic(v) => v.get(index).copied(),
        }
    }

    /// Sets the element at `index` to `value`, returning `false` if `index` is out of bounds.
    ///
    /// If a packed primitive array receives a non-matching [`ManagedValue`] variant (e.g.
    /// untyped object storage), it seamlessly demotes to [`Self::Generic`].
    pub fn set(&mut self, index: usize, value: ManagedValue) -> bool {
        if index >= self.len() {
            return false;
        }
        match (self, value) {
            (Self::U8(v), ManagedValue::I32(x)) => {
                v[index] = x.to_le_bytes()[0];
                true
            }
            (Self::U8(v), ManagedValue::Bool(b)) => {
                v[index] = u8::from(b);
                true
            }
            (Self::U16(v), ManagedValue::I32(x)) => {
                let b = x.to_le_bytes();
                v[index] = u16::from_le_bytes([b[0], b[1]]);
                true
            }
            (Self::U16(v), ManagedValue::Bool(b)) => {
                v[index] = u16::from(b);
                true
            }
            (Self::I32(v), ManagedValue::I32(x)) => {
                v[index] = x;
                true
            }
            (Self::I32(v), ManagedValue::Bool(b)) => {
                v[index] = i32::from(b);
                true
            }
            (Self::I64(v), ManagedValue::I64(x)) => {
                v[index] = x;
                true
            }
            (Self::F32(v), ManagedValue::F32(bits)) => {
                v[index] = bits;
                true
            }
            (Self::F64(v), ManagedValue::F64(bits)) => {
                v[index] = bits;
                true
            }
            (Self::Generic(v), val) => {
                v[index] = val;
                true
            }
            (storage, val) => {
                let mut generic = storage.to_managed_vec();
                generic[index] = val;
                *storage = Self::Generic(generic);
                true
            }
        }
    }

    /// Materializes all elements as a newly allocated `Vec<ManagedValue>`.
    pub fn to_managed_vec(&self) -> Vec<ManagedValue> {
        match self {
            Self::U8(v) => v
                .iter()
                .copied()
                .map(|b| ManagedValue::I32(i32::from(b)))
                .collect(),
            Self::U16(v) => v
                .iter()
                .copied()
                .map(|u| ManagedValue::I32(i32::from(u)))
                .collect(),
            Self::I32(v) => v.iter().copied().map(ManagedValue::I32).collect(),
            Self::I64(v) => v.iter().copied().map(ManagedValue::I64).collect(),
            Self::F32(v) => v.iter().copied().map(ManagedValue::F32).collect(),
            Self::F64(v) => v.iter().copied().map(ManagedValue::F64).collect(),
            Self::Generic(v) => v.clone(),
        }
    }

    /// Materializes elements in `start..end` (clamped to `len()`) as a `Vec<ManagedValue>`.
    pub fn slice_to_managed_vec(&self, start: usize, end: usize) -> Vec<ManagedValue> {
        let clamped_end = end.min(self.len());
        let clamped_start = start.min(clamped_end);
        match self {
            Self::U8(v) => v[clamped_start..clamped_end]
                .iter()
                .copied()
                .map(|b| ManagedValue::I32(i32::from(b)))
                .collect(),
            Self::U16(v) => v[clamped_start..clamped_end]
                .iter()
                .copied()
                .map(|u| ManagedValue::I32(i32::from(u)))
                .collect(),
            Self::I32(v) => v[clamped_start..clamped_end]
                .iter()
                .copied()
                .map(ManagedValue::I32)
                .collect(),
            Self::I64(v) => v[clamped_start..clamped_end]
                .iter()
                .copied()
                .map(ManagedValue::I64)
                .collect(),
            Self::F32(v) => v[clamped_start..clamped_end]
                .iter()
                .copied()
                .map(ManagedValue::F32)
                .collect(),
            Self::F64(v) => v[clamped_start..clamped_end]
                .iter()
                .copied()
                .map(ManagedValue::F64)
                .collect(),
            Self::Generic(v) => v[clamped_start..clamped_end].to_vec(),
        }
    }

    /// Returns a lazy iterator yielding each element as a [`ManagedValue`].
    pub fn iter_managed(&self) -> impl ExactSizeIterator<Item = ManagedValue> + '_ {
        (0..self.len()).map(move |idx| match self {
            Self::U8(v) => ManagedValue::I32(i32::from(v[idx])),
            Self::U16(v) => ManagedValue::I32(i32::from(v[idx])),
            Self::I32(v) => ManagedValue::I32(v[idx]),
            Self::I64(v) => ManagedValue::I64(v[idx]),
            Self::F32(v) => ManagedValue::F32(v[idx]),
            Self::F64(v) => ManagedValue::F64(v[idx]),
            Self::Generic(v) => v[idx],
        })
    }

    /// Returns a shared slice of packed `u8` elements if this array uses [`Self::U8`].
    pub fn as_u8_slice(&self) -> Option<&[u8]> {
        match self {
            Self::U8(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    /// Returns a mutable slice of packed `u8` elements if this array uses [`Self::U8`].
    pub fn as_u8_mut_slice(&mut self) -> Option<&mut [u8]> {
        match self {
            Self::U8(v) => Some(v.as_mut_slice()),
            _ => None,
        }
    }

    /// Returns a shared slice of packed `u16` elements if this array uses [`Self::U16`].
    pub fn as_u16_slice(&self) -> Option<&[u16]> {
        match self {
            Self::U16(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    /// Returns a mutable slice of packed `u16` elements if this array uses [`Self::U16`].
    pub fn as_u16_mut_slice(&mut self) -> Option<&mut [u16]> {
        match self {
            Self::U16(v) => Some(v.as_mut_slice()),
            _ => None,
        }
    }

    /// Returns a shared slice of packed `i32` elements if this array uses [`Self::I32`].
    pub fn as_i32_slice(&self) -> Option<&[i32]> {
        match self {
            Self::I32(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    /// Returns a mutable slice of packed `i32` elements if this array uses [`Self::I32`].
    pub fn as_i32_mut_slice(&mut self) -> Option<&mut [i32]> {
        match self {
            Self::I32(v) => Some(v.as_mut_slice()),
            _ => None,
        }
    }

    /// Returns a shared slice of packed `i64` elements if this array uses [`Self::I64`].
    pub fn as_i64_slice(&self) -> Option<&[i64]> {
        match self {
            Self::I64(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    /// Returns a mutable slice of packed `i64` elements if this array uses [`Self::I64`].
    pub fn as_i64_mut_slice(&mut self) -> Option<&mut [i64]> {
        match self {
            Self::I64(v) => Some(v.as_mut_slice()),
            _ => None,
        }
    }

    /// Returns a shared slice of packed `f32` bit patterns if this array uses [`Self::F32`].
    pub fn as_f32_bits_slice(&self) -> Option<&[u32]> {
        match self {
            Self::F32(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    /// Returns a mutable slice of packed `f32` bit patterns if this array uses [`Self::F32`].
    pub fn as_f32_bits_mut_slice(&mut self) -> Option<&mut [u32]> {
        match self {
            Self::F32(v) => Some(v.as_mut_slice()),
            _ => None,
        }
    }

    /// Returns a shared slice of packed `f64` bit patterns if this array uses [`Self::F64`].
    pub fn as_f64_bits_slice(&self) -> Option<&[u64]> {
        match self {
            Self::F64(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    /// Returns a mutable slice of packed `f64` bit patterns if this array uses [`Self::F64`].
    pub fn as_f64_bits_mut_slice(&mut self) -> Option<&mut [u64]> {
        match self {
            Self::F64(v) => Some(v.as_mut_slice()),
            _ => None,
        }
    }
}

/// Managed object allocated inside [`crate::GcHeap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeapObject {
    /// Immutable managed `System.String` instance.
    String(String),
    /// Managed class instance with its runtime [`TypeId`] and field slots.
    Instance {
        /// Runtime [`TypeId`] of this instance.
        type_id: TypeId,
        /// Instance field values ordered by `FieldLayout` slot index.
        fields: Vec<ManagedValue>,
    },
    /// Zero-based single-dimensional managed array (`T[]`).
    Array {
        /// Element kind of this array.
        element_kind: ArrayElementKind,
        /// Contiguous element storage (packed native buffers for `I32`/`F32`/`F64`).
        elements: ArrayStorage,
    },
    /// Managed boxed value-type instance (`box <T>`).
    Boxed {
        /// Runtime [`TypeId`] of the boxed value type (for example [`TypeId::INT32`]).
        type_id: TypeId,
        /// Boxed value payload.
        value: ManagedValue,
    },
    /// Managed delegate instance (`System.Delegate` / `System.MulticastDelegate` subclass).
    Delegate {
        /// Runtime [`TypeId`] of the concrete delegate class.
        type_id: TypeId,
        /// Bound receiver object (`None` for static methods, `Some(r)` for instance methods).
        target: Option<GcRef>,
        /// Managed target method handle loaded via `ldftn` or `ldvirtftn`.
        method: MethodHandle,
    },
    /// Managed mutable `System.Text.StringBuilder` instance backed by an owned UTF-8 buffer.
    StringBuilder {
        /// Accumulated character contents.
        buffer: String,
    },
    /// Managed growable `System.Collections.Generic.List<T>` instance whose elements are
    /// precisely traced by [`crate::GcHeap`].
    List {
        /// Concrete closed generic [`TypeId`] of this `List<T>` instantiation.
        type_id: TypeId,
        /// Element classification of items stored in this list.
        element_kind: ArrayElementKind,
        /// Growable element storage traced during GC mark traversal.
        items: Vec<ManagedValue>,
    },
    /// Managed `System.Collections.Generic.Dictionary<TKey, TValue>` instance whose keys
    /// AND values are both precisely traced by [`crate::GcHeap`].
    Dictionary {
        /// Concrete closed generic [`TypeId`] of this `Dictionary<TKey, TValue>` instantiation.
        type_id: TypeId,
        /// Optional `IEqualityComparer<TKey>` handle (`StringComparer`, etc.).
        comparer: Option<GcRef>,
        /// Key-value entries traced during GC mark traversal (both keys and values).
        entries: Vec<(ManagedValue, ManagedValue)>,
    },
    /// Managed `System.Threading.Tasks.Task` or `Task<T>` instance whose `result` and
    /// `exception` references are both precisely traced by [`crate::GcHeap`].
    Task {
        /// Runtime [`TypeId`] (`TypeId::TASK` or closed `Task<T>` instantiation).
        type_id: TypeId,
        /// Lifecycle state of this task (`Pending`, `Completed`, or `Faulted`).
        state: TaskState,
        /// Completed result payload (`ManagedValue::Null` for non-generic `Task` or pending).
        result: ManagedValue,
        /// Captured managed exception object when `state == TaskState::Faulted`.
        exception: Option<GcRef>,
    },
    /// Managed `System.Type` runtime reflection object.
    RuntimeType {
        /// Reflected runtime [`TypeId`].
        type_id: TypeId,
        /// Fully qualified `.NET` type name (`Namespace.Name` or `Name`).
        full_name: String,
    },
    /// Managed `System.Reflection.MethodInfo` reflection object.
    MethodInfo {
        /// Runtime [`TypeId`] of the declaring type.
        declaring_type: TypeId,
        /// Raw 32-bit `MethodDef` metadata token.
        method_token: u32,
        /// Method name.
        name: String,
    },
    /// Managed `System.Reflection.FieldInfo` reflection object.
    FieldInfo {
        /// Runtime [`TypeId`] of the declaring type.
        declaring_type: TypeId,
        /// Deterministic field slot index.
        field_slot: usize,
        /// Field name.
        name: String,
    },
    /// Managed `System.Reflection.PropertyInfo` reflection object.
    PropertyInfo {
        /// Runtime [`TypeId`] of the declaring type.
        declaring_type: TypeId,
        /// Property name.
        name: String,
    },
    /// Managed `System.Net.Http.HttpClient` instance.
    HttpClient {
        /// Optional configured base URI string.
        base_address: Option<String>,
    },
    /// Managed `System.Net.Http.HttpResponseMessage` instance.
    HttpResponseMessage {
        /// HTTP status code (e.g., `200`, `404`).
        status_code: i32,
        /// Decoded response body payload.
        body: String,
        /// Optional `Content-Type` header value captured from the HTTP response.
        content_type: Option<String>,
    },
    /// Managed `System.Net.Http.HttpContent`, `JsonContent`, or `StringContent` instance.
    HttpContent {
        /// Concrete runtime [`TypeId`] (`HTTP_CONTENT`, `JSON_CONTENT`, or `STRING_CONTENT`).
        type_id: TypeId,
        /// Encoded UTF-8 body payload.
        body: String,
        /// Optional `System.Net.Http.Headers.MediaTypeHeaderValue` handle (GC-traced).
        content_type: Option<GcRef>,
    },
    /// Managed `System.Net.Http.Headers.HttpContentHeaders` view over an [`HeapObject::HttpContent`].
    HttpContentHeaders {
        /// Owning [`HeapObject::HttpContent`] handle (GC-traced).
        content: GcRef,
    },
    /// Managed `System.Net.Http.Headers.MediaTypeHeaderValue` instance.
    MediaTypeHeaderValue {
        /// Media type token (e.g., `"application/json"`).
        media_type: String,
        /// Optional charset parameter (e.g., `Some("utf-8")`).
        char_set: Option<String>,
    },
    /// Safe, bounds-checked, GC-rooted `System.Span<T>` or `System.ReadOnlySpan<T>` view.
    Span {
        /// Closed runtime [`TypeId`] (`Span<T>` or `ReadOnlySpan<T>`).
        type_id: TypeId,
        /// `true` for `ReadOnlySpan<T>`, `false` for mutable `Span<T>`.
        is_readonly: bool,
        /// Element classification of items addressed by this span.
        element_kind: ArrayElementKind,
        /// Backing GC-managed storage (empty, array, or string).
        backing: SpanBacking,
        /// Starting element offset inside `backing`.
        offset: usize,
        /// Number of accessible elements in this slice.
        length: usize,
    },
    /// Managed built-in or LINQ enumerator (`List<T>.Enumerator`, `Dictionary<K, V>.Enumerator`,
    /// `CharEnumerator`, `Span<T>.Enumerator`, or deferred `System.Linq` enumerator).
    Enumerator {
        /// Concrete runtime [`TypeId`] of this enumerator.
        type_id: TypeId,
        /// Active enumerator state machine payload.
        kind: EnumeratorKind,
    },
    /// Deferred `System.Linq.Enumerable` sequence (`IEnumerable<T>` / `IOrderedEnumerable<T>`)
    /// or `Dictionary<K, V>.KeyCollection` / `ValueCollection`.
    LinqSequence {
        /// Concrete runtime [`TypeId`] of this sequence.
        type_id: TypeId,
        /// Deferred sequence descriptor.
        kind: LinqSequenceKind,
    },
    /// Managed `System.Nullable<T>` value-type representation.
    Nullable {
        /// Closed `Nullable<T>` runtime [`TypeId`].
        type_id: TypeId,
        /// Whether this nullable holds a value (`HasValue`).
        has_value: bool,
        /// Contained value when `has_value` is `true` (precisely traced by GC).
        value: ManagedValue,
    },
    /// Exact 96-bit base-10 `System.Decimal` value (`lo`, `mid`, `hi`, `flags`).
    Decimal {
        /// Low 32 bits of the 96-bit unsigned mantissa.
        lo: u32,
        /// Middle 32 bits of the 96-bit unsigned mantissa.
        mid: u32,
        /// High 32 bits of the 96-bit unsigned mantissa.
        hi: u32,
        /// Sign bit (`bit 31`) and base-10 scale `0..=28` (`bits 16..23`).
        flags: u32,
    },
    /// Managed `System.DateTime` value (`ticks` since `0001-01-01T00:00:00` and `DateTimeKind`).
    DateTime {
        /// 100-nanosecond ticks in `0..=3_155_378_975_999_999_999`.
        ticks: i64,
        /// `System.DateTimeKind`: `0 = Unspecified`, `1 = Utc`, `2 = Local`.
        kind: u8,
    },
    /// Managed `System.TimeSpan` value (`ticks` in 100-nanosecond intervals).
    TimeSpan {
        /// Signed 100-nanosecond tick count.
        ticks: i64,
    },
    /// Managed `System.Guid` value stored in `.NET` 16-byte layout (`ToByteArray()` order).
    Guid {
        /// 16-byte `.NET` GUID representation.
        bytes: [u8; 16],
    },
    /// Managed mutable `System.Runtime.CompilerServices.DefaultInterpolatedStringHandler`.
    InterpolatedStringHandler {
        /// Accumulated interpolated text buffer.
        buffer: String,
    },
    /// Managed `System.Collections.Generic.HashSet<T>` instance whose elements are precisely
    /// traced by [`crate::GcHeap`].
    HashSet {
        /// Concrete closed generic [`TypeId`] of this `HashSet<T>` instantiation.
        type_id: TypeId,
        /// Element classification of items stored in this set.
        element_kind: ArrayElementKind,
        /// Optional `IEqualityComparer<T>` handle (`StringComparer`, etc.).
        comparer: Option<GcRef>,
        /// Deduplicated insertion-ordered items traced during GC mark traversal.
        items: Vec<ManagedValue>,
    },
    /// Managed FIFO `System.Collections.Generic.Queue<T>` instance whose elements are
    /// precisely traced by [`crate::GcHeap`].
    Queue {
        /// Concrete closed generic [`TypeId`] of this `Queue<T>` instantiation.
        type_id: TypeId,
        /// Element classification of items stored in this queue.
        element_kind: ArrayElementKind,
        /// FIFO element storage traced during GC mark traversal.
        items: VecDeque<ManagedValue>,
    },
    /// Managed LIFO `System.Collections.Generic.Stack<T>` instance whose elements are
    /// precisely traced by [`crate::GcHeap`].
    Stack {
        /// Concrete closed generic [`TypeId`] of this `Stack<T>` instantiation.
        type_id: TypeId,
        /// Element classification of items stored in this stack.
        element_kind: ArrayElementKind,
        /// LIFO element storage (top of stack at the back) traced during GC mark traversal.
        items: Vec<ManagedValue>,
    },
    /// Managed thread-safe `System.Collections.Concurrent.ConcurrentDictionary<TKey, TValue>`
    /// instance whose keys and values are precisely traced by [`crate::GcHeap`], with
    /// per-entry monotonic version counters supporting lock-free CAS `AddOrUpdate` retries.
    ConcurrentDictionary {
        /// Concrete closed generic [`TypeId`] of this `ConcurrentDictionary<K, V>`.
        type_id: TypeId,
        /// `(key, value, version)` entries traced during GC mark traversal.
        entries: Vec<(ManagedValue, ManagedValue, u64)>,
        /// Next monotonic entry version tag.
        next_version: u64,
    },
    /// Managed `System.Text.Encoding` instance (`Encoding.UTF8` / `Encoding.ASCII`).
    Encoding {
        /// Concrete character encoding variant.
        kind: EncodingKind,
    },
    /// Managed `System.IO.MemoryStream` instance backed by a growable byte buffer.
    MemoryStream {
        /// Raw byte payload.
        buffer: Vec<u8>,
        /// Current stream read/write cursor.
        position: usize,
        /// Whether writes are permitted (true for `new MemoryStream()` and `new MemoryStream(byte[])`).
        writable: bool,
        /// Whether `Dispose()` / `Close()` has been invoked.
        closed: bool,
    },
    /// Managed `System.IO.StreamWriter` instance targeting a `MemoryStream` or file path.
    StreamWriter {
        /// Destination stream or filesystem path.
        target: StreamWriterTarget,
        /// Character encoding used to serialize written text.
        encoding: EncodingKind,
        /// Buffered encoded bytes awaiting `Flush()` or `Dispose()`.
        buffer: Vec<u8>,
        /// Whether `Dispose()` / `Close()` has been invoked.
        closed: bool,
    },
    /// Managed `System.IO.StreamReader` instance reading from a `MemoryStream` or file path.
    StreamReader {
        /// Optional backing `MemoryStream` handle (traced by GC).
        stream: Option<GcRef>,
        /// Whether `Dispose()` leaves the underlying stream open.
        leave_open: bool,
        /// Character encoding used to decode bytes.
        encoding: EncodingKind,
        /// Buffered decoded byte storage.
        buffer: Vec<u8>,
        /// Current byte read cursor within `buffer`.
        byte_pos: usize,
        /// Whether leading UTF-8 BOM detection has already run.
        bom_checked: bool,
        /// Whether `Dispose()` / `Close()` has been invoked.
        closed: bool,
    },
    /// Managed `System.Diagnostics.Stopwatch` high-resolution monotonic timer.
    Stopwatch {
        /// Accumulated elapsed ticks in `Stopwatch.Frequency` (`10_000_000` ticks/sec).
        elapsed_ticks: i64,
        /// Start instant when `IsRunning == true`.
        started_at: Option<Instant>,
    },
    /// Managed `System.Text.RegularExpressions.Regex` compiled pattern descriptor.
    Regex {
        /// Regular expression pattern text.
        pattern: String,
        /// Bitmask of `System.Text.RegularExpressions.RegexOptions`.
        options: i32,
    },
    /// Managed `System.Text.RegularExpressions.Match` result object.
    RegexMatch {
        /// Whether the match succeeded.
        success: bool,
        /// Original input text (used for `NextMatch()`).
        input: String,
        /// Starting UTF-16 code unit offset of the match.
        index: usize,
        /// Length of the match in UTF-16 code units.
        length: usize,
        /// Capturing groups (`groups[0]` is the full match).
        groups: Vec<RegexGroupData>,
        /// Next character index in `input` for `NextMatch()`.
        next_char_index: usize,
        /// Pattern used to produce this match (for `NextMatch()`).
        pattern: String,
        /// `RegexOptions` bitmask used to produce this match (for `NextMatch()`).
        options: i32,
    },
    /// Managed `System.Text.RegularExpressions.Group` object.
    RegexGroup {
        /// Whether the group matched.
        success: bool,
        /// Captured text.
        value: String,
        /// Starting UTF-16 code unit offset.
        index: usize,
        /// Length in UTF-16 code units.
        length: usize,
    },
    /// Managed `System.Text.RegularExpressions.GroupCollection` object.
    RegexGroupCollection {
        /// Ordered capturing groups (`0..count`).
        groups: Vec<RegexGroupData>,
    },
    /// Managed `System.Text.RegularExpressions.MatchCollection` object whose match handles
    /// are traced by [`crate::GcHeap`].
    RegexMatchCollection {
        /// Ordered `RegexMatch` object references traced by GC.
        matches: Vec<GcRef>,
    },
    /// Managed `System.Threading.CancellationTokenSource` instance whose registered
    /// callbacks, linked sources, and waiting tasks are precisely traced by [`crate::GcHeap`].
    CancellationTokenSource {
        /// Whether cancellation has been requested.
        canceled: bool,
        /// Whether `Dispose()` has been called.
        disposed: bool,
        /// Monotonic timer generation incremented by `CancelAfter`/`Cancel`/`Dispose`.
        timer_generation: u64,
        /// Next monotonic registration ID for `CancellationToken.Register`.
        next_registration_id: u64,
        /// Registered `(registration_id, Action delegate)` callbacks traced by GC.
        callbacks: Vec<(u64, GcRef)>,
        /// Child linked `CancellationTokenSource` handles traced by GC.
        linked_children: Vec<GcRef>,
        /// Parent `CancellationTokenSource` handles traced by GC (for unlink on dispose).
        linked_parents: Vec<GcRef>,
        /// Pending async `Task` handles awaiting cancellation notification (traced by GC).
        cancel_waiter_tasks: Vec<GcRef>,
    },
    /// Managed `System.Threading.CancellationToken` value-type handle.
    CancellationToken {
        /// Optional backing `CancellationTokenSource` handle (traced by GC).
        source: Option<GcRef>,
        /// `true` for tokens constructed via `new CancellationToken(true)`.
        always_canceled: bool,
    },
    /// Managed `System.Threading.CancellationTokenRegistration` value-type handle.
    CancellationTokenRegistration {
        /// Backing `CancellationTokenSource` handle (`None` for empty/disposed registration).
        source: Option<GcRef>,
        /// Registration identifier within `source`.
        registration_id: u64,
    },
    /// Managed `System.Threading.Tasks.TaskCompletionSource` or `TaskCompletionSource<T>`.
    TaskCompletionSource {
        /// Concrete runtime [`TypeId`] (`TASK_COMPLETION_SOURCE` or closed `TASK_COMPLETION_SOURCE_OF_T`).
        type_id: TypeId,
        /// Backing managed `Task` or `Task<T>` handle (traced by GC).
        task_ref: GcRef,
    },
    /// Managed `System.Threading.SemaphoreSlim` concurrency gate whose pending `WaitAsync`
    /// tasks are precisely traced by [`crate::GcHeap`].
    SemaphoreSlim {
        /// Currently available semaphore slots.
        current_count: i32,
        /// Maximum permitted semaphore slots.
        max_count: i32,
        /// Whether `Dispose()` has been called.
        disposed: bool,
        /// FIFO queue of pending `WaitAsync` `Task` handles traced by GC.
        async_waiters: VecDeque<GcRef>,
    },
    /// Managed `System.Threading.Channels.Channel<T>` bounded or unbounded async channel
    /// whose buffered items, completion task/error, and async waiters are precisely traced
    /// by [`crate::GcHeap`].
    Channel {
        /// Concrete closed `Channel<T>` runtime [`TypeId`].
        type_id: TypeId,
        /// Element classification of buffered items.
        element_kind: ArrayElementKind,
        /// Optional bounded capacity (`None` for unbounded channels).
        capacity: Option<usize>,
        /// FIFO buffered items traced by GC.
        buffer: VecDeque<ManagedValue>,
        /// Whether `Complete()`/`TryComplete()` has been invoked.
        completed: bool,
        /// Optional terminal error supplied to `Complete(Exception)`.
        completion_error: Option<GcRef>,
        /// `ChannelReader<T>.Completion` managed `Task` handle traced by GC.
        completion_task: GcRef,
        /// FIFO queue of blocked bounded writers `(item, write_task)` traced by GC.
        pending_writers: VecDeque<(ManagedValue, GcRef)>,
        /// FIFO queue of blocked `ReadAsync` `Task<T>` waiters traced by GC.
        pending_readers: VecDeque<GcRef>,
        /// FIFO queue of blocked `WaitToReadAsync` `Task<bool>` waiters traced by GC.
        pending_wait_to_read: VecDeque<GcRef>,
    },
    /// Managed `System.Threading.Channels.ChannelReader<T>` view over a [`HeapObject::Channel`].
    ChannelReader {
        /// Concrete closed `ChannelReader<T>` runtime [`TypeId`].
        type_id: TypeId,
        /// Backing [`HeapObject::Channel`] handle traced by GC.
        channel: GcRef,
    },
    /// Managed `System.Threading.Channels.ChannelWriter<T>` view over a [`HeapObject::Channel`].
    ChannelWriter {
        /// Concrete closed `ChannelWriter<T>` runtime [`TypeId`].
        type_id: TypeId,
        /// Backing [`HeapObject::Channel`] handle traced by GC.
        channel: GcRef,
    },
    /// Pure-safe arbitrary-precision signed `System.Numerics.BigInteger`.
    BigInteger {
        /// Sign flag: `-1` (negative), `0` (zero), or `+1` (positive).
        sign: i8,
        /// Little-endian base-`2^32` unsigned magnitude limbs (empty when `sign == 0`).
        limbs: Vec<u32>,
    },
    /// Parsed read-only `System.Text.Json.JsonDocument` DOM arena.
    JsonDocument {
        /// Flat arena of parsed JSON DOM nodes.
        nodes: Vec<JsonDomNode>,
        /// Index of the root node inside `nodes`.
        root: usize,
        /// Whether `Dispose()` has been called.
        disposed: bool,
    },
    /// Read-only `System.Text.Json.JsonElement` value-type view into a [`HeapObject::JsonDocument`].
    JsonElement {
        /// Owning [`HeapObject::JsonDocument`] handle (`None` for `default(JsonElement)`).
        doc: Option<GcRef>,
        /// Target node index within `doc`'s arena.
        node_index: usize,
    },
    /// Read-only `System.Text.Json.JsonProperty` value-type `(Name, Value)` pair.
    JsonProperty {
        /// Owning [`HeapObject::JsonDocument`] handle (`None` for `default(JsonProperty)`).
        doc: Option<GcRef>,
        /// Unescaped property name.
        name: String,
        /// Arena index of the property value node.
        value_index: usize,
    },
    /// `System.Text.Json.JsonElement+ArrayEnumerator` value-type enumerator.
    JsonArrayEnumerator {
        /// Owning [`HeapObject::JsonDocument`] handle.
        doc: Option<GcRef>,
        /// Arena indices of array elements.
        elements: Vec<usize>,
        /// Signed cursor (`-1` before first `MoveNext()`).
        cursor: isize,
    },
    /// `System.Text.Json.JsonElement+ObjectEnumerator` value-type enumerator.
    JsonObjectEnumerator {
        /// Owning [`HeapObject::JsonDocument`] handle.
        doc: Option<GcRef>,
        /// Ordered `(name, value_node_index)` pairs.
        properties: Vec<(String, usize)>,
        /// Signed cursor (`-1` before first `MoveNext()`).
        cursor: isize,
    },
    /// Managed `System.Security.Cryptography.SHA256` hasher instance.
    Sha256 {
        /// Whether `Dispose()` has been called.
        disposed: bool,
    },
    /// Managed `System.Security.Cryptography.SHA384` hasher instance.
    Sha384 {
        /// Whether `Dispose()` has been called.
        disposed: bool,
    },
    /// Managed `System.Security.Cryptography.SHA512` hasher instance.
    Sha512 {
        /// Whether `Dispose()` has been called.
        disposed: bool,
    },
    /// Managed `System.Security.Cryptography.HMACSHA256` keyed hasher instance.
    HmacSha256 {
        /// Raw HMAC key bytes.
        key: Vec<u8>,
        /// Whether `Dispose()` has been called.
        disposed: bool,
    },
    /// Managed `System.Security.Cryptography.HMACSHA384` keyed hasher instance.
    HmacSha384 {
        /// Raw HMAC key bytes.
        key: Vec<u8>,
        /// Whether `Dispose()` has been called.
        disposed: bool,
    },
    /// Managed `System.Security.Cryptography.HMACSHA512` keyed hasher instance.
    HmacSha512 {
        /// Raw HMAC key bytes.
        key: Vec<u8>,
        /// Whether `Dispose()` has been called.
        disposed: bool,
    },
    /// Managed `System.Security.Cryptography.AesGcm` AEAD cipher instance (NIST SP 800-38D).
    AesGcm {
        /// Expanded FIPS 197 AES round keys (zeroized on `Dispose()`).
        round_keys: Vec<u32>,
        /// Number of AES rounds (`10`, `12`, or `14`).
        rounds: u8,
        /// Precomputed GHASH authentication subkey `H = AES_K(0^128)` (zeroized on `Dispose()`).
        h_subkey: [u8; 16],
        /// Optional fixed tag size in bytes (`12..=16`) configured at construction.
        tag_size: Option<u8>,
        /// Whether `Dispose()` has been called.
        disposed: bool,
    },
    /// Managed `System.Security.Cryptography.KeySizes` descriptor (`MinSize`, `MaxSize`, `SkipSize`).
    KeySizes {
        /// Minimum valid size.
        min_size: i32,
        /// Maximum valid size.
        max_size: i32,
        /// Step between valid sizes.
        skip_size: i32,
    },
    /// Managed `System.Security.Cryptography.ChaCha20Poly1305` RFC 8439 AEAD cipher instance.
    ChaCha20Poly1305 {
        /// Raw 256-bit (32-byte) `ChaCha20` key (zeroized on `Dispose()`).
        key: [u8; 32],
        /// Whether `Dispose()` has been called.
        disposed: bool,
    },
    /// Managed `System.Threading.Lock` (C# 13 / .NET 9–10) reentrant mutual-exclusion lock.
    ThreadingLock {
        /// Raw `ManagedThreadId` currently owning this lock (`None` when unlocked).
        owner_thread: Option<u64>,
        /// Reentrant recursion depth held by `owner_thread` (`0` when unlocked).
        recursion_count: u32,
    },
    /// Managed `System.Threading.Lock+Scope` ref-struct RAII guard returned by `Lock.EnterScope()`.
    ThreadingLockScope {
        /// Underlying `System.Threading.Lock` handle (`None` when default-initialized or disposed).
        lock_ref: Option<GcRef>,
    },
    /// Managed `System.Threading.ReaderWriterLockSlim` supporting concurrent readers,
    /// exclusive writers, upgradeable read-to-write promotion, and optional recursion.
    ReaderWriterLockSlim {
        /// `0` = `LockRecursionPolicy.NoRecursion`, `1` = `LockRecursionPolicy.SupportsRecursion`.
        recursion_policy: i32,
        /// Active read-lock holders as `(raw_thread_id, recursion_count)` pairs.
        read_holders: Vec<(u64, u32)>,
        /// Active upgradeable-read holder as `(raw_thread_id, recursion_count)`.
        upgradeable_holder: Option<(u64, u32)>,
        /// Active exclusive write-lock holder as `(raw_thread_id, recursion_count)`.
        write_holder: Option<(u64, u32)>,
        /// Number of threads currently waiting to enter write mode.
        waiting_write_count: u32,
        /// Whether `Dispose()` has been called.
        disposed: bool,
    },
    /// Managed `System.Threading.CountdownEvent` multi-threaded fan-out/fan-in barrier.
    CountdownEvent {
        /// Initial count configured at construction or via `Reset(int)`.
        initial_count: i32,
        /// Remaining count before the event becomes signaled (`0` = signaled).
        current_count: i32,
        /// Whether `Dispose()` has been called.
        disposed: bool,
    },
    /// Managed `System.Security.Cryptography.RandomNumberGenerator` instance.
    RandomNumberGenerator {
        /// Whether `Dispose()` has been called.
        disposed: bool,
    },
    /// Managed `System.Random` PRNG instance.
    Random {
        /// Underlying PRNG state variant.
        kind: RandomStateKind,
    },
    /// Managed RFC 1951/1952 `System.IO.Compression.GZipStream` or `DeflateStream`.
    CompressionStream {
        /// Framing kind (`GZip` or `Deflate`).
        kind: CompressionStreamKind,
        /// Compression or decompression direction.
        mode: CompressionModeKind,
        /// Underlying managed stream handle (traced by GC).
        base_stream: GcRef,
        /// Whether `Dispose()` leaves `base_stream` open.
        leave_open: bool,
        /// Accumulated plaintext bytes awaiting final compression on `Dispose()`.
        write_buffer: Vec<u8>,
        /// Lazily decompressed payload for `Decompress` mode.
        decoded_buffer: Option<Vec<u8>>,
        /// Current read cursor inside `decoded_buffer`.
        read_pos: usize,
        /// Whether `Dispose()` / `Close()` has been invoked.
        closed: bool,
    },
    /// Managed `System.Uri` parsed RFC 3986 URI object.
    Uri {
        /// Exact original string supplied to the `Uri` constructor.
        original_string: String,
        /// `true` for absolute URIs, `false` for relative URIs.
        is_absolute: bool,
        /// Lowercased URI scheme (empty for relative URIs).
        scheme: String,
        /// Optional `user[:pass]` component without trailing `@`.
        user_info: String,
        /// Lowercased host component (or IPv6 bracketed host).
        host: String,
        /// Effective port number (`-1` when none/unknown).
        port: i32,
        /// Whether `port` equals the default port for `scheme`.
        is_default_port: bool,
        /// Normalized percent-encoded absolute path (starting with `/` for authority URIs).
        absolute_path: String,
        /// Query string including leading `?` (or empty).
        query: String,
        /// Fragment string including leading `#` (or empty).
        fragment: String,
        /// Canonical percent-encoded `AbsoluteUri`.
        absolute_uri: String,
        /// Canonical `.NET` `ToString()` representation.
        display_string: String,
    },
    /// Managed mutable `System.UriBuilder` instance.
    UriBuilder {
        /// Scheme component (default `"http"`).
        scheme: String,
        /// Optional user name component.
        user_name: String,
        /// Optional password component.
        password: String,
        /// Host component (default `"localhost"`).
        host: String,
        /// Port component (`-1` means default port for scheme).
        port: i32,
        /// Path component (default `"/"`).
        path: String,
        /// Query component (with or without leading `?`).
        query: String,
        /// Fragment component (with or without leading `#`).
        fragment: String,
    },
    /// Managed `System.IO.FileStream` referencing an open OS file handle ID.
    FileStream {
        /// Opaque OS file handle ID stored in the runtime's safe file handle table.
        handle_id: u64,
        /// Filesystem path opened by this stream.
        path: String,
        /// Whether reads are permitted.
        can_read: bool,
        /// Whether writes are permitted.
        can_write: bool,
        /// Whether `Dispose()` / `Close()` has been invoked.
        closed: bool,
    },
    /// Managed `System.IO.BinaryWriter` wrapping any managed `System.IO.Stream`.
    BinaryWriter {
        /// Underlying managed stream handle (traced by GC).
        stream: GcRef,
        /// Character encoding used for string/char serialization.
        encoding: EncodingKind,
        /// Whether `Dispose()` leaves the underlying stream open.
        leave_open: bool,
        /// Whether `Dispose()` / `Close()` has been invoked.
        closed: bool,
    },
    /// Managed `System.IO.BinaryReader` wrapping any managed `System.IO.Stream`.
    BinaryReader {
        /// Underlying managed stream handle (traced by GC).
        stream: GcRef,
        /// Character encoding used for string/char deserialization.
        encoding: EncodingKind,
        /// Whether `Dispose()` leaves the underlying stream open.
        leave_open: bool,
        /// Whether `Dispose()` / `Close()` has been invoked.
        closed: bool,
    },
    /// Managed `System.Net.IPAddress` value.
    IpAddress {
        /// IPv4 or IPv6 address.
        addr: IpAddr,
    },
    /// Managed `System.Net.IPEndPoint` pairing an `IPAddress` with a TCP/UDP port.
    IpEndPoint {
        /// Managed `IPAddress` handle (traced by GC).
        address: GcRef,
        /// Port number (`0..=65535`).
        port: i32,
    },
    /// Managed `System.Net.Sockets.TcpListener` referencing a listener ID in `SocketRegistry`.
    TcpListener {
        /// Active listener handle ID when started (`None` before `Start()` or after `Stop()`).
        listener_id: Option<u64>,
        /// Configured bind IP address.
        bind_ip: IpAddr,
        /// Configured or OS-assigned bound local port.
        bound_port: u16,
        /// Whether the listener is currently active.
        started: bool,
        /// Whether `Dispose()` has been invoked.
        disposed: bool,
    },
    /// Managed `System.Net.Sockets.TcpClient` referencing a connected stream ID in `SocketRegistry`.
    TcpClient {
        /// Active TCP stream handle ID when connected.
        stream_id: Option<u64>,
        /// Whether `Dispose()` / `Close()` has been invoked.
        disposed: bool,
    },
    /// Managed `System.Net.Sockets.NetworkStream` polymorphic with `System.IO.Stream`.
    NetworkStream {
        /// Active TCP stream handle ID in `SocketRegistry`.
        stream_id: u64,
        /// Whether `Dispose()` / `Close()` has been invoked.
        closed: bool,
    },
    /// Managed `System.Reflection.ConstructorInfo` reflection object.
    ConstructorInfo {
        /// Runtime [`TypeId`] of the declaring type.
        declaring_type: TypeId,
        /// Raw 32-bit `MethodDef` metadata token of the `.ctor`.
        method_token: u32,
        /// Constructor name (`".ctor"` or `".cctor"`).
        name: String,
    },
    /// Managed `System.Reflection.Assembly` runtime reflection object.
    RuntimeAssembly {
        /// 0-based index of the loaded assembly (`0` = entry assembly, `1..` = sibling assemblies).
        assembly_index: usize,
        /// Simple assembly name from the `Assembly` (`0x20`) metadata table.
        name: String,
    },
    /// Managed `System.Reflection.AssemblyName` runtime reflection object.
    AssemblyName {
        /// Simple assembly name.
        name: String,
    },
    /// Managed `System.StringComparer` singleton/instance (`Ordinal`, `OrdinalIgnoreCase`).
    StringComparer {
        /// Active string comparison mode.
        kind: StringComparerKind,
    },
    /// Managed `System.Xml.Linq.XName` expanded XML name.
    XmlName {
        /// Local XML element or attribute name.
        local_name: String,
        /// Optional XML namespace URI (empty when unqualified).
        namespace_name: String,
    },
    /// Managed `System.Xml.Linq.XAttribute` mutable XML attribute.
    XmlAttribute {
        /// Owning `XName` handle (traced by GC).
        name: GcRef,
        /// Unescaped attribute string value.
        value: String,
    },
    /// Managed `System.Xml.Linq.XElement` mutable XML 1.0 element node.
    XmlElement {
        /// Owning `XName` handle (traced by GC).
        name: GcRef,
        /// Ordered attribute handles (`HeapObject::XmlAttribute`, traced by GC).
        attributes: Vec<GcRef>,
        /// Ordered child nodes (`Element`, `Text`, `CData`, `Comment`; elements traced by GC).
        children: Vec<XmlChild>,
    },
    /// Managed `System.Xml.Linq.XDocument` mutable XML 1.0 document container.
    XmlDocument {
        /// Optional XML declaration `(version, encoding, standalone)`.
        declaration: Option<(String, Option<String>, Option<String>)>,
        /// Optional root `XElement` handle (traced by GC).
        root: Option<GcRef>,
        /// Ordered top-level document nodes (comments and root element; elements traced by GC).
        children: Vec<XmlChild>,
    },
    /// Managed `System.Text.Json.JsonNamingPolicy` singleton (`CamelCase`).
    JsonNamingPolicy {
        /// Built-in naming policy strategy.
        kind: JsonNamingPolicyKind,
    },
    /// Managed `System.Text.Json.JsonSerializerOptions` configuration object.
    JsonSerializerOptions {
        /// Whether JSON output uses pretty-printed 2-space indentation (`WriteIndented`).
        write_indented: bool,
        /// Whether deserialization matches property names case-insensitively.
        property_name_case_insensitive: bool,
        /// Optional `JsonNamingPolicy` handle (traced by GC).
        property_naming_policy: Option<GcRef>,
    },
    /// Managed `System.Text.Json.JsonWriterOptions` value-type configuration struct.
    JsonWriterOptions {
        /// Whether `Utf8JsonWriter` emits indented JSON (`Indented`).
        indented: bool,
    },
    /// Managed `System.Text.Json.Utf8JsonWriter` streaming UTF-8 JSON writer.
    Utf8JsonWriter {
        /// Target managed `System.IO.Stream` handle (traced by GC).
        stream: GcRef,
        /// Whether output is pretty-printed with 2-space indentation.
        indented: bool,
        /// Buffered UTF-8 bytes pending `Flush()` or `Dispose()`.
        buffer: Vec<u8>,
        /// Active nested object/array container stack.
        stack: Vec<JsonWriterContainer>,
        /// Whether a property name was written via `WritePropertyName` awaiting its value.
        pending_property: bool,
        /// Total number of bytes flushed to `stream` so far.
        bytes_committed: i64,
        /// Whether `Dispose()` has been invoked.
        disposed: bool,
    },
    /// Managed GC-traced binary min-heap `System.Collections.Generic.PriorityQueue<TElement, TPriority>`.
    PriorityQueue {
        /// Concrete closed generic [`TypeId`] of this `PriorityQueue<TElement, TPriority>`.
        type_id: TypeId,
        /// Binary min-heap nodes `(element, priority)` traced during GC mark traversal.
        nodes: Vec<(ManagedValue, ManagedValue)>,
    },
    /// Managed `System.Index` value-type representation (`value >= 0`, `from_end`).
    Index {
        /// Non-negative index magnitude.
        value: i32,
        /// `true` when indexing from the end of a collection (`^value`).
        from_end: bool,
    },
    /// Managed `System.Range` value-type representation (`start..end`).
    Range {
        /// Non-negative start index magnitude.
        start_value: i32,
        /// Whether start index is from the end.
        start_from_end: bool,
        /// Non-negative end index magnitude.
        end_value: i32,
        /// Whether end index is from the end.
        end_from_end: bool,
    },
    /// Safe, bounds-checked, GC-traced `System.Memory<T>` or `System.ReadOnlyMemory<T>` view.
    Memory {
        /// Closed runtime [`TypeId`] (`Memory<T>` or `ReadOnlyMemory<T>`).
        type_id: TypeId,
        /// `true` for `ReadOnlyMemory<T>`, `false` for mutable `Memory<T>`.
        is_readonly: bool,
        /// Element classification of items addressed by this memory view.
        element_kind: ArrayElementKind,
        /// Backing GC-managed storage (empty, array, or string).
        backing: SpanBacking,
        /// Starting element offset inside `backing`.
        offset: usize,
        /// Number of accessible elements in this slice.
        length: usize,
    },
    /// Safe, GC-traced `System.ArraySegment<T>` view over a 1D array.
    ArraySegment {
        /// Closed runtime [`TypeId`] of `ArraySegment<T>`.
        type_id: TypeId,
        /// Element classification of the backing array.
        element_kind: ArrayElementKind,
        /// Optional backing `HeapObject::Array` handle (`None` for `default`/`Empty`).
        array: Option<GcRef>,
        /// Starting element offset inside `array`.
        offset: usize,
        /// Number of elements in the segment.
        count: usize,
    },
    /// Pure-safe GC-traced `System.Buffers.ArrayPool<T>` bucket pool (`ArrayPool<T>.Shared`).
    ArrayPool {
        /// Closed runtime [`TypeId`] of `ArrayPool<T>`.
        type_id: TypeId,
        /// Element classification of arrays managed by this pool.
        element_kind: ArrayElementKind,
        /// Power-of-2 length buckets (`bucket[i]` holds arrays of length `16 << i`), all GC-traced.
        buckets: Vec<Vec<GcRef>>,
    },
    /// Immutable GC-traced `System.Collections.Immutable.ImmutableArray<T>` snapshot.
    ImmutableArray {
        /// Closed runtime [`TypeId`] of `ImmutableArray<T>`.
        type_id: TypeId,
        /// Element classification of items stored in this immutable array.
        element_kind: ArrayElementKind,
        /// Optional backing immutable `HeapObject::Array` (`None` for `default(ImmutableArray<T>)`).
        backing: Option<GcRef>,
    },
    /// Mutable builder `System.Collections.Immutable.ImmutableArray<T>.Builder`.
    ImmutableArrayBuilder {
        /// Closed runtime [`TypeId`] of `ImmutableArray<T>.Builder`.
        type_id: TypeId,
        /// Element classification of items stored in this builder.
        element_kind: ArrayElementKind,
        /// Mutable items traced during GC mark traversal.
        items: Vec<ManagedValue>,
        /// Logical builder capacity.
        capacity: usize,
    },
    /// Immutable GC-traced `System.Collections.Immutable.ImmutableList<T>` snapshot.
    ImmutableList {
        /// Closed runtime [`TypeId`] of `ImmutableList<T>`.
        type_id: TypeId,
        /// Element classification of items stored in this immutable list.
        element_kind: ArrayElementKind,
        /// Immutable element snapshot traced during GC mark traversal.
        items: Vec<ManagedValue>,
    },
    /// Mutable builder `System.Collections.Immutable.ImmutableList<T>.Builder`.
    ImmutableListBuilder {
        /// Closed runtime [`TypeId`] of `ImmutableList<T>.Builder`.
        type_id: TypeId,
        /// Element classification of items stored in this builder.
        element_kind: ArrayElementKind,
        /// Mutable element storage traced during GC mark traversal.
        items: Vec<ManagedValue>,
    },
    /// Immutable GC-traced `System.Collections.Immutable.ImmutableDictionary<TKey, TValue>` snapshot.
    ImmutableDictionary {
        /// Closed runtime [`TypeId`] of `ImmutableDictionary<TKey, TValue>`.
        type_id: TypeId,
        /// Optional key `IEqualityComparer<TKey>` handle (`StringComparer`, etc.).
        comparer: Option<GcRef>,
        /// Immutable key-value snapshot entries traced during GC mark traversal.
        entries: Vec<(ManagedValue, ManagedValue)>,
    },
    /// Mutable builder `System.Collections.Immutable.ImmutableDictionary<TKey, TValue>.Builder`.
    ImmutableDictionaryBuilder {
        /// Closed runtime [`TypeId`] of `ImmutableDictionary<TKey, TValue>.Builder`.
        type_id: TypeId,
        /// Optional key `IEqualityComparer<TKey>` handle (`StringComparer`, etc.).
        comparer: Option<GcRef>,
        /// Mutable key-value entries traced during GC mark traversal.
        entries: Vec<(ManagedValue, ManagedValue)>,
    },
    /// Managed `System.DateOnly` calendar date value (`0 = 0001-01-01` .. `3_652_058 = 9999-12-31`).
    DateOnly {
        /// Zero-based proleptic Gregorian day number since `0001-01-01`.
        day_number: i32,
    },
    /// Managed `System.TimeOnly` time-of-day value (`0..864_000_000_000` 100ns ticks).
    TimeOnly {
        /// Elapsed 100-nanosecond ticks since `00:00:00.0000000`.
        ticks: i64,
    },
    /// Managed `System.DateTimeOffset` UTC instant plus whole-minute UTC offset.
    DateTimeOffset {
        /// UTC instant in `.NET` 100-nanosecond ticks since `0001-01-01T00:00:00Z`.
        utc_ticks: i64,
        /// Signed offset from UTC in whole minutes (`-840..=840`, i.e. `-14:00..=+14:00`).
        offset_minutes: i16,
    },
    /// Managed `System.Threading.Tasks.ParallelOptions` configuration object.
    ParallelOptions {
        /// Configured max concurrency (`-1` default or positive integer).
        max_degree_of_parallelism: i32,
        /// Optional `System.Threading.CancellationToken` handle (traced by GC).
        cancellation_token: Option<GcRef>,
    },
    /// Managed `System.Threading.Tasks.ParallelLoopResult` struct.
    ParallelLoopResult {
        /// `true` when the parallel loop ran to completion.
        is_completed: bool,
        /// Lowest iteration index from which `Break` was called, if any.
        lowest_break_iteration: Option<i64>,
    },
    /// Managed `System.IO.Compression.ZipArchive` instance whose backing stream and entries
    /// are precisely traced by [`crate::GcHeap`].
    ZipArchive {
        /// Underlying managed `System.IO.Stream` (`MemoryStream` or `FileStream`), traced by GC.
        stream: GcRef,
        /// Active archive access mode (`Read`, `Create`, or `Update`).
        mode: ZipArchiveModeKind,
        /// Whether `Dispose()` leaves `stream` open.
        leave_open: bool,
        /// Ordered live `HeapObject::ZipArchiveEntry` handles traced by GC.
        entries: Vec<GcRef>,
        /// Whether `Dispose()` has been invoked.
        disposed: bool,
    },
    /// Managed `System.IO.Compression.ZipArchiveEntry` representing a single entry in a
    /// [`HeapObject::ZipArchive`].
    ZipArchiveEntry {
        /// Owning [`HeapObject::ZipArchive`] handle traced by GC.
        archive: GcRef,
        /// Full entry path within the archive (e.g. `"dir/file.txt"`).
        full_name: String,
        /// PKWARE compression method (`0` = Stored, `8` = Deflate).
        compression_method: u16,
        /// IEEE 802.3 CRC-32 checksum of the uncompressed payload.
        crc32: u32,
        /// Uncompressed payload size in bytes.
        uncompressed_length: u64,
        /// Compressed payload size in bytes.
        compressed_length: u64,
        /// Compressed (or stored) entry bytes.
        compressed_data: Vec<u8>,
        /// Whether `Delete()` has been invoked on this entry.
        deleted: bool,
    },
    /// Managed `System.IO.Stream` returned by `ZipArchiveEntry.Open()` for reading or writing
    /// an entry's payload.
    ZipEntryStream {
        /// Owning [`HeapObject::ZipArchiveEntry`] handle traced by GC.
        entry: GcRef,
        /// Owning [`HeapObject::ZipArchive`] handle traced by GC.
        archive: GcRef,
        /// Whether reads are permitted.
        can_read: bool,
        /// Whether writes are permitted.
        can_write: bool,
        /// Whether seeking is permitted (`Update` mode).
        can_seek: bool,
        /// In-memory uncompressed entry buffer.
        buffer: Vec<u8>,
        /// Current stream read/write cursor.
        position: usize,
        /// `true` if the buffer was modified and must be re-encoded into `entry` on flush/dispose.
        dirty: bool,
        /// Whether `Dispose()` / `Close()` has been invoked.
        closed: bool,
    },
    /// Managed `System.Collections.Generic.Comparer<T>` default or delegate-backed comparer.
    Comparer {
        /// Closed `Comparer<T>` runtime [`TypeId`].
        type_id: TypeId,
        /// Optional `Comparison<T>` delegate handle (traced by GC; `None` for `Comparer<T>.Default`).
        comparison: Option<GcRef>,
    },
    /// Managed GC-traced `System.Collections.Generic.SortedDictionary<TKey, TValue>` whose
    /// comparer, keys, and values are maintained in strictly ascending key order.
    SortedDictionary {
        /// Closed `SortedDictionary<TKey, TValue>` runtime [`TypeId`].
        type_id: TypeId,
        /// Optional `IComparer<TKey>` handle (`StringComparer`, `Comparer<T>`, or custom instance).
        comparer: Option<GcRef>,
        /// Strictly ascending key-ordered `(key, value)` pairs traced by GC.
        entries: Vec<(ManagedValue, ManagedValue)>,
    },
    /// Managed GC-traced `System.Collections.Generic.SortedSet<T>` whose comparer and elements
    /// are maintained in strictly ascending order without duplicates.
    SortedSet {
        /// Closed `SortedSet<T>` runtime [`TypeId`].
        type_id: TypeId,
        /// Element classification of items stored in this sorted set.
        element_kind: ArrayElementKind,
        /// Optional `IComparer<T>` handle (`StringComparer`, `Comparer<T>`, or custom instance).
        comparer: Option<GcRef>,
        /// Strictly ascending deduplicated items traced by GC.
        items: Vec<ManagedValue>,
    },
    /// Managed GC-traced doubly-linked `System.Collections.Generic.LinkedList<T>`.
    LinkedList {
        /// Closed `LinkedList<T>` runtime [`TypeId`].
        type_id: TypeId,
        /// Closed `LinkedListNode<T>` runtime [`TypeId`] used when allocating nodes.
        node_type_id: TypeId,
        /// Element classification of node values.
        element_kind: ArrayElementKind,
        /// First node handle (`None` when empty), traced by GC.
        head: Option<GcRef>,
        /// Last node handle (`None` when empty), traced by GC.
        tail: Option<GcRef>,
        /// Number of linked nodes currently owned by this list.
        count: usize,
    },
    /// Managed GC-traced node `System.Collections.Generic.LinkedListNode<T>` belonging to an
    /// optional [`HeapObject::LinkedList`].
    LinkedListNode {
        /// Closed `LinkedListNode<T>` runtime [`TypeId`].
        type_id: TypeId,
        /// Owning `LinkedList<T>` handle (`None` when detached), traced by GC.
        list: Option<GcRef>,
        /// Previous node handle (`None` at head or when detached), traced by GC.
        prev: Option<GcRef>,
        /// Next node handle (`None` at tail or when detached), traced by GC.
        next: Option<GcRef>,
        /// Node payload value traced by GC.
        value: ManagedValue,
    },
    /// Managed GC-traced insertion-ordered `System.Collections.Generic.OrderedDictionary<TKey, TValue>`.
    OrderedDictionary {
        /// Closed `OrderedDictionary<TKey, TValue>` runtime [`TypeId`].
        type_id: TypeId,
        /// Optional `IEqualityComparer<TKey>` handle (`StringComparer`, etc.).
        comparer: Option<GcRef>,
        /// Insertion-ordered `(key, value)` pairs traced by GC.
        entries: Vec<(ManagedValue, ManagedValue)>,
    },
    /// Managed GC-traced immutable `System.Collections.Frozen.FrozenDictionary<TKey, TValue>`.
    FrozenDictionary {
        /// Closed `FrozenDictionary<TKey, TValue>` runtime [`TypeId`].
        type_id: TypeId,
        /// Optional `IEqualityComparer<TKey>` handle (`StringComparer`, etc.).
        comparer: Option<GcRef>,
        /// Immutable `(key, value)` entries traced by GC.
        entries: Vec<(ManagedValue, ManagedValue)>,
    },
    /// Managed GC-traced immutable `System.Collections.Frozen.FrozenSet<T>`.
    FrozenSet {
        /// Closed `FrozenSet<T>` runtime [`TypeId`].
        type_id: TypeId,
        /// Element classification of items stored in this frozen set.
        element_kind: ArrayElementKind,
        /// Optional `IEqualityComparer<T>` handle (`StringComparer`, etc.).
        comparer: Option<GcRef>,
        /// Deduplicated immutable items traced by GC.
        items: Vec<ManagedValue>,
    },
    /// Pure-safe GC-managed `System.Buffers.SearchValues<T>` (`char` or `byte`).
    SearchValues {
        /// Closed `SearchValues<T>` runtime [`TypeId`].
        type_id: TypeId,
        /// Backing fast lookup table.
        kind: SearchValuesKind,
    },
    /// Managed GC-traced thread-safe `System.Lazy<T>` wrapper.
    Lazy {
        /// Closed `System.Lazy<T>` runtime [`TypeId`].
        type_id: TypeId,
        /// Current initialization lifecycle state.
        state: LazyState,
        /// `LazyThreadSafetyMode`: `0 = None`, `1 = PublicationOnly`, `2 = ExecutionAndPublication`.
        thread_safety_mode: u8,
        /// Optional `Func<T>` value factory delegate (traced by GC; cleared once published/faulted).
        value_factory: Option<GcRef>,
        /// Published value once `state == LazyState::Created` (traced by GC).
        value: ManagedValue,
        /// Cached exception object when `state == LazyState::Faulted` (traced by GC).
        cached_exception: Option<GcRef>,
    },
    /// Managed GC-traced async `System.Threading.PeriodicTimer`.
    PeriodicTimer {
        /// Configured tick interval in `.NET` 100-nanosecond ticks (`> 0`).
        period_ticks: i64,
        /// Monotonic deadline for the next tick.
        next_tick_at: Instant,
        /// `true` once `Dispose()` has been called.
        disposed: bool,
        /// Currently active pending `Task<bool>` waiter (traced by GC).
        active_waiter: Option<GcRef>,
        /// Monotonic generation bumped on `set_Period` / `Dispose`.
        generation: u64,
    },
    /// Managed `System.Diagnostics.ActivitySource` W3C tracing source.
    ActivitySource {
        /// Source name.
        name: String,
        /// Optional source version string (`""` by default).
        version: Option<String>,
        /// `true` once `Dispose()` has been called.
        disposed: bool,
    },
    /// Managed `System.Diagnostics.ActivityListener` W3C tracing listener.
    ActivityListener {
        /// Optional `Func<ActivitySource, bool>` filter delegate (traced by GC).
        should_listen_to: Option<GcRef>,
        /// Optional `SampleActivity<ActivityContext>` delegate (traced by GC).
        sample: Option<GcRef>,
        /// Optional `SampleActivity<string>` delegate (traced by GC).
        sample_using_parent_id: Option<GcRef>,
        /// Optional `Action<Activity>` started callback delegate (traced by GC).
        activity_started: Option<GcRef>,
        /// Optional `Action<Activity>` stopped callback delegate (traced by GC).
        activity_stopped: Option<GcRef>,
        /// `true` once `Dispose()` has been called.
        disposed: bool,
    },
    /// Managed `System.Diagnostics.Activity` W3C distributed tracing span.
    Activity {
        /// Operation name passed to constructor or `StartActivity`.
        operation_name: String,
        /// Display name (defaults to `operation_name`).
        display_name: String,
        /// Owning `ActivitySource` handle (traced by GC; `None` for standalone `new Activity`).
        source: Option<GcRef>,
        /// Parent `Activity` handle (traced by GC).
        parent: Option<GcRef>,
        /// Previous `Activity.Current` handle restored on `Stop()`/`Dispose()` (traced by GC).
        previous_current: Option<GcRef>,
        /// 32 lowercase hex character W3C `TraceId` (`""` before start).
        trace_id: String,
        /// 16 lowercase hex character W3C `SpanId` (`""` before start).
        span_id: String,
        /// 16 lowercase hex character W3C `ParentSpanId` (`"0000000000000000"` when root).
        parent_span_id: String,
        /// `ActivityTraceFlags` (`0 = None`, `1 = Recorded`).
        trace_flags: i32,
        /// `ActivityKind` (`0 = Internal..4 = Consumer`).
        kind: i32,
        /// `ActivityStatusCode` (`0 = Unset`, `1 = Ok`, `2 = Error`).
        status: i32,
        /// Optional status description (preserved when `status == Error`).
        status_description: Option<String>,
        /// Whether `IsAllDataRequested` is enabled.
        is_all_data_requested: bool,
        /// Ordered `(key, value)` tag entries traced by GC.
        tags: Vec<(String, ManagedValue)>,
        /// Ordered `HeapObject::ActivityEvent` handles traced by GC.
        events: Vec<GcRef>,
        /// UTC start timestamp in `.NET` 100ns ticks.
        start_time_utc_ticks: i64,
        /// Monotonic start instant (populated on start).
        start_instant: Option<Instant>,
        /// Elapsed duration in `.NET` 100ns ticks (`0` until stopped).
        duration_ticks: i64,
        /// `true` once started.
        started: bool,
        /// `true` once stopped/disposed.
        stopped: bool,
        /// Matching `ActivityListener` handles to notify on stop (traced by GC).
        matched_listeners: Vec<GcRef>,
    },
    /// Managed `System.Diagnostics.ActivityEvent` value type.
    ActivityEvent {
        /// Event name.
        name: String,
        /// UTC timestamp in `.NET` 100ns ticks.
        timestamp_utc_ticks: i64,
        /// Optional event tags traced by GC.
        tags: Vec<(String, ManagedValue)>,
    },
    /// Managed `System.Diagnostics.ActivityTraceId` value type (32 lowercase hex chars).
    ActivityTraceId {
        /// 32 lowercase hex characters.
        hex: String,
    },
    /// Managed `System.Diagnostics.ActivitySpanId` value type (16 lowercase hex chars).
    ActivitySpanId {
        /// 16 lowercase hex characters.
        hex: String,
    },
    /// Managed `System.Diagnostics.ActivityContext` value type.
    ActivityContext {
        /// 32 lowercase hex W3C `TraceId`.
        trace_id: String,
        /// 16 lowercase hex W3C `SpanId`.
        span_id: String,
        /// `ActivityTraceFlags` (`0 = None`, `1 = Recorded`).
        trace_flags: i32,
        /// Whether this context is remote.
        is_remote: bool,
    },
    /// Managed `System.Diagnostics.ActivityCreationOptions<T>` value type passed to `Sample`.
    ActivityCreationOptions {
        /// Closed `ActivityCreationOptions<T>` runtime [`TypeId`].
        type_id: TypeId,
        /// Owning `ActivitySource` handle (traced by GC).
        source: GcRef,
        /// Requested operation name.
        name: String,
        /// Requested `ActivityKind`.
        kind: i32,
        /// Parent 32-hex `TraceId`.
        parent_trace_id: String,
        /// Parent 16-hex `SpanId`.
        parent_span_id: String,
        /// Parent `ActivityTraceFlags`.
        parent_trace_flags: i32,
        /// Generated 32-hex `TraceId`.
        trace_id: String,
    },
    /// Managed pure-safe loopback RFC 6455 `System.Net.WebSockets.ClientWebSocket`.
    ClientWebSocket {
        /// `WebSocketState` (`0=None..6=Aborted`).
        state: i32,
        /// Optional `WebSocketCloseStatus` once closed or close-received.
        close_status: Option<i32>,
        /// Optional close status description.
        close_status_description: Option<String>,
        /// Connection handle registered in `ThreadRegistry`.
        ws_id: Option<u64>,
        /// `true` once `Dispose()` has been called.
        disposed: bool,
    },
    /// Managed `System.Net.WebSockets.WebSocketReceiveResult`.
    WebSocketReceiveResult {
        /// Number of payload bytes written into the caller's receive buffer.
        count: i32,
        /// Whether this receive completed the message.
        end_of_message: bool,
        /// `WebSocketMessageType` (`0=Text`, `1=Binary`, `2=Close`).
        message_type: i32,
        /// Optional `WebSocketCloseStatus` (`Some` for Close messages).
        close_status: Option<i32>,
        /// Optional close status description.
        close_status_description: Option<String>,
    },
    /// Managed GC-traced thread-safe FIFO `System.Collections.Concurrent.ConcurrentQueue<T>`.
    ConcurrentQueue {
        /// Closed `ConcurrentQueue<T>` runtime [`TypeId`].
        type_id: TypeId,
        /// Element classification for `ToArray()` and default values.
        element_kind: ArrayElementKind,
        /// FIFO items traced by GC.
        items: VecDeque<ManagedValue>,
    },
    /// Managed GC-traced thread-safe unordered `System.Collections.Concurrent.ConcurrentBag<T>`.
    ConcurrentBag {
        /// Closed `ConcurrentBag<T>` runtime [`TypeId`].
        type_id: TypeId,
        /// Element classification for `ToArray()` and default values.
        element_kind: ArrayElementKind,
        /// Items traced by GC.
        items: Vec<ManagedValue>,
    },
    /// Managed GC-traced bounded/unbounded `System.Collections.Concurrent.BlockingCollection<T>`.
    BlockingCollection {
        /// Closed `BlockingCollection<T>` runtime [`TypeId`].
        type_id: TypeId,
        /// Element classification for `ToArray()` and default values.
        element_kind: ArrayElementKind,
        /// Positive capacity for bounded collection, or `-1` for unbounded.
        bounded_capacity: i32,
        /// FIFO items traced by GC.
        items: VecDeque<ManagedValue>,
        /// `true` once `CompleteAdding()` has been called.
        adding_completed: bool,
        /// `true` once `Dispose()` has been called.
        disposed: bool,
    },
    /// Managed `IEnumerable<T>` wrapper returned by `BlockingCollection<T>.GetConsumingEnumerable`.
    BlockingCollectionConsumingEnumerable {
        /// Closed runtime [`TypeId`].
        type_id: TypeId,
        /// Backing `BlockingCollection<T>` handle (traced by GC).
        bc_ref: GcRef,
        /// Optional `CancellationTokenSource` handle (traced by GC).
        cts_ref: Option<GcRef>,
        /// `true` if constructed from a pre-canceled token (`new CancellationToken(true)`).
        always_canceled: bool,
    },
    /// Managed `System.Text.CompositeFormat` parsed composite format template.
    CompositeFormat {
        /// Original validated composite format string (`CompositeFormat.Format`).
        format: String,
        /// Minimum argument count required by placeholders (`CompositeFormat.MinimumArgumentCount`).
        min_arg_count: usize,
    },
    /// Managed `System.Diagnostics.Metrics.Meter` instance.
    Meter {
        /// Meter name (`Meter.Name`).
        name: String,
        /// Optional meter version (`Meter.Version`).
        version: Option<String>,
        /// Instruments created by this meter (GC-traced).
        instruments: Vec<GcRef>,
        /// Whether `Meter.Dispose()` has been called.
        disposed: bool,
    },
    /// Managed `System.Diagnostics.Metrics.Counter<T>`, `UpDownCounter<T>`, or `Histogram<T>`.
    MetricInstrument {
        /// Closed generic runtime [`TypeId`] (`Counter<T>`, `UpDownCounter<T>`, or `Histogram<T>`).
        type_id: TypeId,
        /// Instrument kind (`Counter`, `UpDownCounter`, or `Histogram`).
        kind: MetricInstrumentKind,
        /// Numeric measurement element kind `T`.
        value_kind: MetricValueKind,
        /// Owning [`HeapObject::Meter`] handle (GC-traced).
        meter: GcRef,
        /// Instrument name (`Instrument.Name`).
        name: String,
        /// Optional measurement unit (`Instrument.Unit`).
        unit: Option<String>,
        /// Optional human-readable description (`Instrument.Description`).
        description: Option<String>,
        /// Active `(listener_ref, optional_state_ref)` subscriptions (GC-traced).
        subscriptions: Vec<(GcRef, Option<GcRef>)>,
    },
    /// Managed `System.Diagnostics.Metrics.MeterListener` instance.
    MeterListener {
        /// Optional `Action<Instrument, MeterListener>` callback (GC-traced).
        instrument_published: Option<GcRef>,
        /// Optional `Action<Instrument, object?>` completion callback (GC-traced).
        measurements_completed: Option<GcRef>,
        /// Registered `MeasurementCallback<T>` delegates keyed by [`MetricValueKind`] (GC-traced).
        callbacks: Vec<(MetricValueKind, GcRef)>,
        /// Enabled `(instrument_ref, optional_state_ref)` pairs (GC-traced).
        enabled_instruments: Vec<(GcRef, Option<GcRef>)>,
        /// Whether `MeterListener.Start()` has been invoked.
        started: bool,
        /// Whether `MeterListener.Dispose()` has been invoked.
        disposed: bool,
    },
    /// Managed `System.Text.Rune` Unicode scalar value (`0..=0xD7FF | 0xE000..=0x10FFFF`).
    Rune {
        /// Validated Unicode scalar value.
        value: u32,
    },
    /// Managed `System.Text.StringRuneEnumerator` returned by `string.EnumerateRunes()`.
    StringRuneEnumerator {
        /// Backing managed `System.String` handle (traced by GC), or `None` for `default`.
        text: Option<GcRef>,
        /// Next UTF-16 code unit offset to decode.
        utf16_offset: usize,
        /// Most recently decoded Unicode scalar value (`Current`).
        current: u32,
    },
    /// Mutable `System.Text.Json.Nodes.JsonObject` DOM node (traced by GC).
    JsonObject {
        /// Owning parent `JsonObject` or `JsonArray` handle (traced by GC).
        parent: Option<GcRef>,
        /// Whether property lookups are ASCII/Unicode case-insensitive (`JsonNodeOptions`).
        case_insensitive: bool,
        /// Ordered `(property_name, child_node_or_null)` entries (traced by GC).
        properties: Vec<(String, Option<GcRef>)>,
    },
    /// Mutable `System.Text.Json.Nodes.JsonArray` DOM node (traced by GC).
    JsonArray {
        /// Owning parent `JsonObject` or `JsonArray` handle (traced by GC).
        parent: Option<GcRef>,
        /// Ordered child node handles (`None` represents JSON `null`, traced by GC).
        items: Vec<Option<GcRef>>,
    },
    /// Mutable `System.Text.Json.Nodes.JsonValue` scalar DOM node (traced by GC).
    JsonValue {
        /// Owning parent `JsonObject` or `JsonArray` handle (traced by GC).
        parent: Option<GcRef>,
        /// Underlying scalar JSON value.
        scalar: JsonNodeScalar,
    },
    /// Managed `System.Text.Json.Nodes.JsonNodeOptions` value type.
    JsonNodeOptions {
        /// Whether `JsonObject` property lookups are case-insensitive.
        property_name_case_insensitive: bool,
    },
    /// Managed `System.SequencePosition` cursor value type.
    SequencePosition {
        /// Backing segment object handle (traced by GC), or `None` for `default`.
        object: Option<GcRef>,
        /// Non-negative offset within the segment.
        integer: i32,
    },
    /// Managed `System.Buffers.ReadOnlySequence<T>` single-segment buffer sequence.
    ReadOnlySequence {
        /// Closed `ReadOnlySequence<T>` runtime [`TypeId`].
        type_id: TypeId,
        /// Element classification (`ArrayElementKind::U8` for `byte`).
        element_kind: ArrayElementKind,
        /// Backing managed `T[]` array handle (traced by GC), or `None` when empty.
        data: Option<GcRef>,
        /// Starting element offset within `data`.
        start: usize,
        /// Number of elements in this sequence slice.
        length: usize,
    },
    /// Managed `System.IO.Pipelines.PipeOptions` configuration instance.
    PipeOptions {
        /// Unread byte count at which `PipeWriter.FlushAsync` pauses (0 = disabled).
        pause_writer_threshold: i64,
        /// Unread byte count below which paused writers resume.
        resume_writer_threshold: i64,
        /// Minimum segment buffer length returned by `PipeWriter.GetMemory`/`GetSpan`.
        minimum_segment_size: i32,
        /// `UseSynchronizationContext` option flag.
        use_synchronization_context: bool,
    },
    /// Managed `System.IO.Pipelines.Pipe` bounded backpressure streaming queue.
    Pipe {
        /// Pause threshold in bytes (`0` disables backpressure pausing).
        pause_writer_threshold: usize,
        /// Resume threshold in bytes.
        resume_writer_threshold: usize,
        /// Minimum segment buffer length returned by `GetMemory`/`GetSpan`.
        minimum_segment_size: usize,
        /// Currently leased write buffer `byte[]` handle (traced by GC).
        active_write_buffer: Option<GcRef>,
        /// Cursor offset within `active_write_buffer` already advanced.
        active_write_offset: usize,
        /// Advanced but not-yet-flushed bytes staged by `PipeWriter.Advance`.
        uncommitted_bytes: Vec<u8>,
        /// Committed unread bytes visible to `PipeReader`.
        unread_bytes: VecDeque<u8>,
        /// Byte count from front of `unread_bytes` already examined by the reader.
        last_examined_rel: usize,
        /// Backing `byte[]` snapshot exposed by the current active read (traced by GC).
        snapshot_data: Option<GcRef>,
        /// Byte length of the active read snapshot.
        snapshot_len: usize,
        /// `true` between `ReadAsync`/`TryRead` returning data and `AdvanceTo`.
        reading_in_progress: bool,
        /// `true` once `PipeWriter.Complete` has been invoked.
        writer_completed: bool,
        /// Optional exception supplied to `PipeWriter.Complete(ex)` (traced by GC).
        writer_exception: Option<GcRef>,
        /// `true` once `PipeReader.Complete` has been invoked.
        reader_completed: bool,
        /// Optional exception supplied to `PipeReader.Complete(ex)` (traced by GC).
        reader_exception: Option<GcRef>,
        /// Pending cancellation flag set by `PipeReader.CancelPendingRead`.
        read_canceled: bool,
        /// Pending cancellation flag set by `PipeWriter.CancelPendingFlush`.
        flush_canceled: bool,
        /// Pending `Task<ReadResult>` awaiting data or writer completion (traced by GC).
        pending_read: Option<GcRef>,
        /// Pending `Task<FlushResult>` waiters paused by backpressure (traced by GC).
        pending_flushes: VecDeque<GcRef>,
        /// Cached `PipeReader` wrapper handle (traced by GC).
        reader_ref: Option<GcRef>,
        /// Cached `PipeWriter` wrapper handle (traced by GC).
        writer_ref: Option<GcRef>,
    },
    /// Managed `System.IO.Pipelines.PipeWriter` wrapper referencing a [`HeapObject::Pipe`].
    PipeWriter {
        /// Owning [`HeapObject::Pipe`] handle (traced by GC).
        pipe: GcRef,
    },
    /// Managed `System.IO.Pipelines.PipeReader` wrapper referencing a [`HeapObject::Pipe`].
    PipeReader {
        /// Owning [`HeapObject::Pipe`] handle (traced by GC).
        pipe: GcRef,
    },
    /// Managed `System.IO.Pipelines.ReadResult` value type.
    PipeReadResult {
        /// `ReadOnlySequence<byte>` buffer handle (traced by GC).
        buffer: GcRef,
        /// `true` if the read was canceled via `CancelPendingRead`.
        is_canceled: bool,
        /// `true` if the writer has completed.
        is_completed: bool,
    },
    /// Managed `System.IO.Pipelines.FlushResult` value type.
    PipeFlushResult {
        /// `true` if the flush was canceled via `CancelPendingFlush`.
        is_canceled: bool,
        /// `true` if the reader has completed.
        is_completed: bool,
    },
}

/// Scalar payload stored inside a managed `System.Text.Json.Nodes.JsonValue`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonNodeScalar {
    /// JSON string scalar.
    String(String),
    /// JSON boolean scalar (`true` / `false`).
    Bool(bool),
    /// Signed 32-bit integer scalar.
    I32(i32),
    /// Signed 64-bit integer scalar.
    I64(i64),
    /// Unsigned 32-bit integer scalar.
    U32(u32),
    /// Unsigned 64-bit integer scalar.
    U64(u64),
    /// Single-precision IEEE-754 float stored as raw bits.
    F32(u32),
    /// Double-precision IEEE-754 float stored as raw bits.
    F64(u64),
    /// Raw JSON number lexeme preserved from `JsonNode.Parse(...)`.
    ParsedNumber(String),
}

/// Kind of synchronous `System.Diagnostics.Metrics` instrument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MetricInstrumentKind {
    /// Monotonic additive `Counter<T>`.
    Counter,
    /// Bidirectional additive `UpDownCounter<T>`.
    UpDownCounter,
    /// Distribution-recording `Histogram<T>`.
    Histogram,
}

/// Numeric measurement element type `T` for `System.Diagnostics.Metrics` instruments and callbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MetricValueKind {
    /// `System.Byte` (`u8`).
    Byte,
    /// `System.Int16` (`i16`).
    Int16,
    /// `System.Int32` (`i32`).
    Int32,
    /// `System.Int64` (`i64`).
    Int64,
    /// `System.Single` (`f32`).
    Single,
    /// `System.Double` (`f64`).
    Double,
    /// `System.Decimal`.
    Decimal,
}

impl HeapObject {
    /// Returns the runtime [`TypeId`] of this heap object.
    #[allow(clippy::too_many_lines)]
    pub const fn runtime_type_id(&self) -> TypeId {
        match self {
            Self::String(_) => TypeId::STRING,
            Self::Instance { type_id, .. }
            | Self::Boxed { type_id, .. }
            | Self::Delegate { type_id, .. }
            | Self::List { type_id, .. }
            | Self::Dictionary { type_id, .. }
            | Self::HashSet { type_id, .. }
            | Self::Queue { type_id, .. }
            | Self::Stack { type_id, .. }
            | Self::ConcurrentDictionary { type_id, .. }
            | Self::PriorityQueue { type_id, .. }
            | Self::Memory { type_id, .. }
            | Self::ArraySegment { type_id, .. }
            | Self::ArrayPool { type_id, .. }
            | Self::ImmutableArray { type_id, .. }
            | Self::ImmutableArrayBuilder { type_id, .. }
            | Self::ImmutableList { type_id, .. }
            | Self::ImmutableListBuilder { type_id, .. }
            | Self::ImmutableDictionary { type_id, .. }
            | Self::ImmutableDictionaryBuilder { type_id, .. }
            | Self::Task { type_id, .. }
            | Self::Span { type_id, .. }
            | Self::Enumerator { type_id, .. }
            | Self::LinqSequence { type_id, .. }
            | Self::Nullable { type_id, .. }
            | Self::TaskCompletionSource { type_id, .. }
            | Self::Channel { type_id, .. }
            | Self::ChannelReader { type_id, .. }
            | Self::ChannelWriter { type_id, .. }
            | Self::Comparer { type_id, .. }
            | Self::SortedDictionary { type_id, .. }
            | Self::SortedSet { type_id, .. }
            | Self::LinkedList { type_id, .. }
            | Self::LinkedListNode { type_id, .. }
            | Self::OrderedDictionary { type_id, .. }
            | Self::FrozenDictionary { type_id, .. }
            | Self::FrozenSet { type_id, .. }
            | Self::SearchValues { type_id, .. }
            | Self::Lazy { type_id, .. }
            | Self::ActivityCreationOptions { type_id, .. }
            | Self::ConcurrentQueue { type_id, .. }
            | Self::ConcurrentBag { type_id, .. }
            | Self::BlockingCollection { type_id, .. }
            | Self::BlockingCollectionConsumingEnumerable { type_id, .. }
            | Self::HttpContent { type_id, .. }
            | Self::MetricInstrument { type_id, .. }
            | Self::ReadOnlySequence { type_id, .. } => *type_id,
            Self::Array { .. } => TypeId::ARRAY,
            Self::StringBuilder { .. } => TypeId::STRING_BUILDER,
            Self::RuntimeType { .. } => TypeId::TYPE,
            Self::MethodInfo { .. } => TypeId::METHOD_INFO,
            Self::FieldInfo { .. } => TypeId::FIELD_INFO,
            Self::PropertyInfo { .. } => TypeId::PROPERTY_INFO,
            Self::HttpClient { .. } => TypeId::HTTP_CLIENT,
            Self::HttpResponseMessage { .. } => TypeId::HTTP_RESPONSE_MESSAGE,
            Self::HttpContentHeaders { .. } => TypeId::HTTP_CONTENT_HEADERS,
            Self::MediaTypeHeaderValue { .. } => TypeId::MEDIA_TYPE_HEADER_VALUE,
            Self::Decimal { .. } => TypeId::DECIMAL,
            Self::DateTime { .. } => TypeId::DATE_TIME,
            Self::TimeSpan { .. } => TypeId::TIME_SPAN,
            Self::Guid { .. } => TypeId::GUID,
            Self::InterpolatedStringHandler { .. } => TypeId::DEFAULT_INTERPOLATED_STRING_HANDLER,
            Self::Encoding { .. } => TypeId::ENCODING,
            Self::MemoryStream { .. } => TypeId::MEMORY_STREAM,
            Self::StreamWriter { .. } => TypeId::STREAM_WRITER,
            Self::StreamReader { .. } => TypeId::STREAM_READER,
            Self::Stopwatch { .. } => TypeId::STOPWATCH,
            Self::Regex { .. } => TypeId::REGEX,
            Self::RegexMatch { .. } => TypeId::REGEX_MATCH,
            Self::RegexGroup { .. } => TypeId::REGEX_GROUP,
            Self::RegexGroupCollection { .. } => TypeId::REGEX_GROUP_COLLECTION,
            Self::RegexMatchCollection { .. } => TypeId::REGEX_MATCH_COLLECTION,
            Self::CancellationTokenSource { .. } => TypeId::CANCELLATION_TOKEN_SOURCE,
            Self::CancellationToken { .. } => TypeId::CANCELLATION_TOKEN,
            Self::CancellationTokenRegistration { .. } => TypeId::CANCELLATION_TOKEN_REGISTRATION,
            Self::SemaphoreSlim { .. } => TypeId::SEMAPHORE_SLIM,
            Self::BigInteger { .. } => TypeId::BIG_INTEGER,
            Self::JsonDocument { .. } => TypeId::JSON_DOCUMENT,
            Self::JsonElement { .. } => TypeId::JSON_ELEMENT,
            Self::JsonProperty { .. } => TypeId::JSON_PROPERTY,
            Self::JsonArrayEnumerator { .. } => TypeId::JSON_ARRAY_ENUMERATOR,
            Self::JsonObjectEnumerator { .. } => TypeId::JSON_OBJECT_ENUMERATOR,
            Self::Sha256 { .. } => TypeId::SHA256,
            Self::Sha384 { .. } => TypeId::SHA384,
            Self::Sha512 { .. } => TypeId::SHA512,
            Self::HmacSha256 { .. } => TypeId::HMAC_SHA256,
            Self::HmacSha384 { .. } => TypeId::HMAC_SHA384,
            Self::HmacSha512 { .. } => TypeId::HMAC_SHA512,
            Self::AesGcm { .. } => TypeId::AES_GCM,
            Self::KeySizes { .. } => TypeId::KEY_SIZES,
            Self::ChaCha20Poly1305 { .. } => TypeId::CHACHA20_POLY1305,
            Self::ThreadingLock { .. } => TypeId::THREADING_LOCK,
            Self::ThreadingLockScope { .. } => TypeId::THREADING_LOCK_SCOPE,
            Self::ReaderWriterLockSlim { .. } => TypeId::READER_WRITER_LOCK_SLIM,
            Self::CountdownEvent { .. } => TypeId::COUNTDOWN_EVENT,
            Self::RandomNumberGenerator { .. } => TypeId::RANDOM_NUMBER_GENERATOR,
            Self::Random { .. } => TypeId::RANDOM,
            Self::CompressionStream { kind, .. } => match kind {
                CompressionStreamKind::GZip => TypeId::GZIP_STREAM,
                CompressionStreamKind::Deflate => TypeId::DEFLATE_STREAM,
            },
            Self::Uri { .. } => TypeId::URI,
            Self::UriBuilder { .. } => TypeId::URI_BUILDER,
            Self::FileStream { .. } => TypeId::FILE_STREAM,
            Self::BinaryWriter { .. } => TypeId::BINARY_WRITER,
            Self::BinaryReader { .. } => TypeId::BINARY_READER,
            Self::IpAddress { .. } => TypeId::IP_ADDRESS,
            Self::IpEndPoint { .. } => TypeId::IP_END_POINT,
            Self::TcpListener { .. } => TypeId::TCP_LISTENER,
            Self::TcpClient { .. } => TypeId::TCP_CLIENT,
            Self::NetworkStream { .. } => TypeId::NETWORK_STREAM,
            Self::ConstructorInfo { .. } => TypeId::CONSTRUCTOR_INFO,
            Self::RuntimeAssembly { .. } => TypeId::ASSEMBLY,
            Self::AssemblyName { .. } => TypeId::ASSEMBLY_NAME,
            Self::StringComparer { .. } => TypeId::STRING_COMPARER,
            Self::XmlName { .. } => TypeId::XNAME,
            Self::XmlAttribute { .. } => TypeId::XATTRIBUTE,
            Self::XmlElement { .. } => TypeId::XELEMENT,
            Self::XmlDocument { .. } => TypeId::XDOCUMENT,
            Self::JsonNamingPolicy { .. } => TypeId::JSON_NAMING_POLICY,
            Self::JsonSerializerOptions { .. } => TypeId::JSON_SERIALIZER_OPTIONS,
            Self::JsonWriterOptions { .. } => TypeId::JSON_WRITER_OPTIONS,
            Self::Utf8JsonWriter { .. } => TypeId::UTF8_JSON_WRITER,
            Self::Index { .. } => TypeId::INDEX,
            Self::Range { .. } => TypeId::RANGE,
            Self::DateOnly { .. } => TypeId::DATE_ONLY,
            Self::TimeOnly { .. } => TypeId::TIME_ONLY,
            Self::DateTimeOffset { .. } => TypeId::DATE_TIME_OFFSET,
            Self::ParallelOptions { .. } => TypeId::PARALLEL_OPTIONS,
            Self::ParallelLoopResult { .. } => TypeId::PARALLEL_LOOP_RESULT,
            Self::ZipArchive { .. } => TypeId::ZIP_ARCHIVE,
            Self::ZipArchiveEntry { .. } => TypeId::ZIP_ARCHIVE_ENTRY,
            Self::ZipEntryStream { .. } => TypeId::ZIP_ENTRY_STREAM,
            Self::PeriodicTimer { .. } => TypeId::PERIODIC_TIMER,
            Self::ActivitySource { .. } => TypeId::ACTIVITY_SOURCE,
            Self::ActivityListener { .. } => TypeId::ACTIVITY_LISTENER,
            Self::Activity { .. } => TypeId::ACTIVITY,
            Self::ActivityEvent { .. } => TypeId::ACTIVITY_EVENT,
            Self::ActivityTraceId { .. } => TypeId::ACTIVITY_TRACE_ID,
            Self::ActivitySpanId { .. } => TypeId::ACTIVITY_SPAN_ID,
            Self::ActivityContext { .. } => TypeId::ACTIVITY_CONTEXT,
            Self::ClientWebSocket { .. } => TypeId::CLIENT_WEB_SOCKET,
            Self::WebSocketReceiveResult { .. } => TypeId::WEB_SOCKET_RECEIVE_RESULT,
            Self::CompositeFormat { .. } => TypeId::COMPOSITE_FORMAT,
            Self::Meter { .. } => TypeId::METER,
            Self::MeterListener { .. } => TypeId::METER_LISTENER,
            Self::Rune { .. } => TypeId::RUNE,
            Self::StringRuneEnumerator { .. } => TypeId::STRING_RUNE_ENUMERATOR,
            Self::JsonObject { .. } => TypeId::JSON_OBJECT,
            Self::JsonArray { .. } => TypeId::JSON_ARRAY,
            Self::JsonValue { .. } => TypeId::JSON_VALUE,
            Self::JsonNodeOptions { .. } => TypeId::JSON_NODE_OPTIONS,
            Self::SequencePosition { .. } => TypeId::SEQUENCE_POSITION,
            Self::PipeOptions { .. } => TypeId::PIPE_OPTIONS,
            Self::Pipe { .. } => TypeId::PIPE,
            Self::PipeWriter { .. } => TypeId::PIPE_WRITER,
            Self::PipeReader { .. } => TypeId::PIPE_READER,
            Self::PipeReadResult { .. } => TypeId::PIPE_READ_RESULT,
            Self::PipeFlushResult { .. } => TypeId::PIPE_FLUSH_RESULT,
        }
    }

    /// Fixed per-object slot/header accounting overhead in bytes.
    pub const OBJECT_HEADER_BYTES: usize = 64;

    /// Returns the estimated live managed heap footprint of this object in bytes, including
    /// [`Self::OBJECT_HEADER_BYTES`] plus dynamic payload buffers (arrays, strings, fields,
    /// collections, streams, DOM arenas, and archives).
    #[allow(clippy::too_many_lines)]
    pub fn estimated_bytes(&self) -> usize {
        let mv_size = size_of::<ManagedValue>();
        let extra = match self {
            Self::String(s)
            | Self::JsonValue {
                scalar: JsonNodeScalar::String(s) | JsonNodeScalar::ParsedNumber(s),
                ..
            } => s.len(),
            Self::Instance { fields, .. } => fields.len().saturating_mul(mv_size),
            Self::Array { elements, .. } => elements.byte_len(),
            Self::StringBuilder { buffer } | Self::InterpolatedStringHandler { buffer } => {
                buffer.len()
            }
            Self::List { items, .. }
            | Self::HashSet { items, .. }
            | Self::Stack { items, .. }
            | Self::ImmutableArrayBuilder { items, .. }
            | Self::ImmutableList { items, .. }
            | Self::ImmutableListBuilder { items, .. }
            | Self::SortedSet { items, .. }
            | Self::FrozenSet { items, .. }
            | Self::ConcurrentBag { items, .. } => items.len().saturating_mul(mv_size),
            Self::Queue { items, .. }
            | Self::ConcurrentQueue { items, .. }
            | Self::BlockingCollection { items, .. } => items.len().saturating_mul(mv_size),
            Self::Dictionary { entries, .. }
            | Self::ImmutableDictionary { entries, .. }
            | Self::ImmutableDictionaryBuilder { entries, .. }
            | Self::SortedDictionary { entries, .. }
            | Self::OrderedDictionary { entries, .. }
            | Self::FrozenDictionary { entries, .. } => {
                entries.len().saturating_mul(mv_size.saturating_mul(2))
            }
            Self::ConcurrentDictionary { entries, .. } => entries
                .len()
                .saturating_mul(mv_size.saturating_mul(2).saturating_add(8)),
            Self::PriorityQueue { nodes, .. } => {
                nodes.len().saturating_mul(mv_size.saturating_mul(2))
            }
            Self::Channel { buffer, .. } => buffer.len().saturating_mul(mv_size),
            Self::MemoryStream { buffer, .. }
            | Self::StreamWriter { buffer, .. }
            | Self::StreamReader { buffer, .. }
            | Self::Utf8JsonWriter { buffer, .. }
            | Self::ZipEntryStream { buffer, .. } => buffer.len(),
            Self::CompressionStream {
                write_buffer,
                decoded_buffer,
                ..
            } => write_buffer
                .len()
                .saturating_add(decoded_buffer.as_ref().map_or(0, Vec::len)),
            Self::BigInteger { limbs, .. } => limbs.len().saturating_mul(4),
            Self::JsonDocument { nodes, .. } => {
                nodes.len().saturating_mul(size_of::<JsonDomNode>())
            }
            Self::HttpResponseMessage {
                body, content_type, ..
            } => body
                .len()
                .saturating_add(content_type.as_ref().map_or(0, String::len)),
            Self::HttpContent { body, .. } => body.len(),
            Self::MediaTypeHeaderValue {
                media_type,
                char_set,
            } => media_type
                .len()
                .saturating_add(char_set.as_ref().map_or(0, String::len)),
            Self::Meter {
                name,
                version,
                instruments,
                ..
            } => name
                .len()
                .saturating_add(version.as_ref().map_or(0, String::len))
                .saturating_add(instruments.len().saturating_mul(size_of::<GcRef>())),
            Self::MetricInstrument {
                name,
                unit,
                description,
                subscriptions,
                ..
            } => name
                .len()
                .saturating_add(unit.as_ref().map_or(0, String::len))
                .saturating_add(description.as_ref().map_or(0, String::len))
                .saturating_add(
                    subscriptions
                        .len()
                        .saturating_mul(size_of::<(GcRef, Option<GcRef>)>()),
                ),
            Self::MeterListener {
                callbacks,
                enabled_instruments,
                ..
            } => callbacks
                .len()
                .saturating_mul(size_of::<(MetricValueKind, GcRef)>())
                .saturating_add(
                    enabled_instruments
                        .len()
                        .saturating_mul(size_of::<(GcRef, Option<GcRef>)>()),
                ),
            Self::HmacSha256 { key, .. }
            | Self::HmacSha384 { key, .. }
            | Self::HmacSha512 { key, .. } => key.len(),
            Self::AesGcm { round_keys, .. } => {
                round_keys.len().saturating_mul(4).saturating_add(16)
            }
            Self::ChaCha20Poly1305 { .. } => 32,
            Self::ReaderWriterLockSlim { read_holders, .. } => {
                read_holders.len().saturating_mul(size_of::<(u64, u32)>())
            }
            Self::ZipArchive { entries, .. } => entries.len().saturating_mul(size_of::<GcRef>()),
            Self::ZipArchiveEntry {
                full_name,
                compressed_data,
                ..
            } => full_name.len().saturating_add(compressed_data.len()),
            Self::Regex { pattern, .. } => pattern.len(),
            Self::RegexMatch { input, pattern, .. } => input.len().saturating_add(pattern.len()),
            Self::RegexGroup { value, .. } => value.len(),
            Self::Uri {
                original_string,
                absolute_uri,
                display_string,
                ..
            } => original_string
                .len()
                .saturating_add(absolute_uri.len())
                .saturating_add(display_string.len()),
            Self::RuntimeType { full_name, .. } => full_name.len(),
            Self::MethodInfo { name, .. }
            | Self::FieldInfo { name, .. }
            | Self::PropertyInfo { name, .. }
            | Self::ConstructorInfo { name, .. }
            | Self::RuntimeAssembly { name, .. }
            | Self::AssemblyName { name } => name.len(),
            Self::ArrayPool { buckets, .. } => buckets
                .iter()
                .map(|b| b.len().saturating_mul(size_of::<GcRef>()))
                .fold(0usize, usize::saturating_add),
            Self::CompositeFormat { format, .. } => format.len(),
            Self::JsonObject { properties, .. } => properties
                .iter()
                .map(|(k, _)| k.len().saturating_add(size_of::<(String, Option<GcRef>)>()))
                .fold(0usize, usize::saturating_add),
            Self::JsonArray { items, .. } => items.len().saturating_mul(size_of::<Option<GcRef>>()),
            Self::Pipe {
                uncommitted_bytes,
                unread_bytes,
                pending_flushes,
                ..
            } => uncommitted_bytes
                .len()
                .saturating_add(unread_bytes.len())
                .saturating_add(pending_flushes.len().saturating_mul(size_of::<GcRef>())),
            _ => 0,
        };
        Self::OBJECT_HEADER_BYTES.saturating_add(extra)
    }
}
