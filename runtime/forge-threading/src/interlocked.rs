//! Safe `System.Threading.Interlocked` arithmetic and compare-exchange helpers for
//! 32-bit and 64-bit managed storage locations.
//!
//! Per `.NET` `System.Threading.Interlocked` semantics, `Increment`, `Decrement`, and
//! `Add` wrap on two's-complement overflow (never throwing `OverflowException`) and return
//! the newly stored value, while `Exchange` and `CompareExchange` return the original
//! value observed prior to the operation.

/// Atomically increments a 32-bit managed storage slot (wrapping on overflow) and returns
/// the incremented value (`Interlocked.Increment(ref int)`).
pub const fn interlocked_increment_i32(slot: &mut i32) -> i32 {
    let next = slot.wrapping_add(1);
    *slot = next;
    next
}

/// Atomically increments a 64-bit managed storage slot (wrapping on overflow) and returns
/// the incremented value (`Interlocked.Increment(ref long)`).
pub const fn interlocked_increment_i64(slot: &mut i64) -> i64 {
    let next = slot.wrapping_add(1);
    *slot = next;
    next
}

/// Atomically decrements a 32-bit managed storage slot (wrapping on overflow) and returns
/// the decremented value (`Interlocked.Decrement(ref int)`).
pub const fn interlocked_decrement_i32(slot: &mut i32) -> i32 {
    let next = slot.wrapping_sub(1);
    *slot = next;
    next
}

/// Atomically decrements a 64-bit managed storage slot (wrapping on overflow) and returns
/// the decremented value (`Interlocked.Decrement(ref long)`).
pub const fn interlocked_decrement_i64(slot: &mut i64) -> i64 {
    let next = slot.wrapping_sub(1);
    *slot = next;
    next
}

/// Atomically adds `value` to a 32-bit managed storage slot (wrapping on overflow) and
/// returns the resulting sum (`Interlocked.Add(ref int, int)`).
pub const fn interlocked_add_i32(slot: &mut i32, value: i32) -> i32 {
    let next = slot.wrapping_add(value);
    *slot = next;
    next
}

/// Atomically adds `value` to a 64-bit managed storage slot (wrapping on overflow) and
/// returns the resulting sum (`Interlocked.Add(ref long, long)`).
pub const fn interlocked_add_i64(slot: &mut i64, value: i64) -> i64 {
    let next = slot.wrapping_add(value);
    *slot = next;
    next
}

/// Atomically replaces a 32-bit managed storage slot with `value` and returns the
/// original value (`Interlocked.Exchange(ref int, int)`).
pub const fn interlocked_exchange_i32(slot: &mut i32, value: i32) -> i32 {
    let original = *slot;
    *slot = value;
    original
}

/// Atomically replaces a 64-bit managed storage slot with `value` and returns the
/// original value (`Interlocked.Exchange(ref long, long)`).
pub const fn interlocked_exchange_i64(slot: &mut i64, value: i64) -> i64 {
    let original = *slot;
    *slot = value;
    original
}

/// Atomically compares a 32-bit managed storage slot with `comparand`; if equal, replaces
/// it with `value`. Always returns the original value (`Interlocked.CompareExchange(ref int, int, int)`).
pub const fn interlocked_compare_exchange_i32(slot: &mut i32, value: i32, comparand: i32) -> i32 {
    let original = *slot;
    if original == comparand {
        *slot = value;
    }
    original
}

/// Atomically compares a 64-bit managed storage slot with `comparand`; if equal, replaces
/// it with `value`. Always returns the original value (`Interlocked.CompareExchange(ref long, long, long)`).
pub const fn interlocked_compare_exchange_i64(slot: &mut i64, value: i64, comparand: i64) -> i64 {
    let original = *slot;
    if original == comparand {
        *slot = value;
    }
    original
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interlocked_i32_and_i64_operations_match_dotnet_semantics() {
        let mut x = 10_i32;
        assert_eq!(interlocked_increment_i32(&mut x), 11);
        assert_eq!(interlocked_decrement_i32(&mut x), 10);
        assert_eq!(interlocked_add_i32(&mut x, 5), 15);
        assert_eq!(interlocked_exchange_i32(&mut x, 99), 15);
        assert_eq!(x, 99);
        assert_eq!(interlocked_compare_exchange_i32(&mut x, 42, 10), 99);
        assert_eq!(x, 99);
        assert_eq!(interlocked_compare_exchange_i32(&mut x, 42, 99), 99);
        assert_eq!(x, 42);

        // Wrapping behavior on i32::MAX / i32::MIN
        let mut max32 = i32::MAX;
        assert_eq!(interlocked_increment_i32(&mut max32), i32::MIN);
        assert_eq!(interlocked_decrement_i32(&mut max32), i32::MAX);

        let mut y = 100_i64;
        assert_eq!(interlocked_increment_i64(&mut y), 101);
        assert_eq!(interlocked_decrement_i64(&mut y), 100);
        assert_eq!(interlocked_add_i64(&mut y, -25), 75);
        assert_eq!(interlocked_exchange_i64(&mut y, 500), 75);
        assert_eq!(y, 500);
        assert_eq!(interlocked_compare_exchange_i64(&mut y, 777, 1), 500);
        assert_eq!(y, 500);
        assert_eq!(interlocked_compare_exchange_i64(&mut y, 777, 500), 500);
        assert_eq!(y, 777);
    }
}
