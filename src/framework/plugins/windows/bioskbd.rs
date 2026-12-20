//! Reads the keyboard buffer left in the BIOS data area.
//!
//! The PC BIOS data area is a page of low physical memory at 0x400. A ring
//! buffer at 0x41e holds the keystrokes the BIOS read but the operating system
//! had not yet consumed at the time of the capture, with the read pointer kept
//! at 0x41a. Reading it from physical memory works on images of machines that
//! still booted through the BIOS. Volatility 2's bioskbd did this and
//! Volatility 3 has no equivalent; the layout is the standard PC BIOS data
//! area.
//!
//! Written for this port from public format documentation and observed
//! behavior; licensed under the Volatility Software License 1.0.

use std::sync::Arc;

use crate::error::{Result, VolatilityError};
use crate::framework::context::{Configuration, Context};
use crate::framework::plugins::windows::physical_layer;
use crate::framework::plugins::{OperatingSystem, Plugin, Requirement, RequirementKind};
use crate::framework::renderers::{Column, ColumnType, TreeGrid, Value};

/// The BIOS data area, the keyboard state within it, and the ring buffer the
/// buffer pointer is an address in.
const DATA_AREA: u64 = 0x400;
const KEYBOARD_STATE: u64 = 0x17;
const STATE_BYTES: usize = 39;
const BUFFER_OFFSET: u16 = 0x1e;
const BUFFER_BYTES: usize = 32;

/// Reads the keyboard buffer from Real Mode memory.
pub struct BiosKbd;

impl Plugin for BiosKbd {
    fn name(&self) -> &'static str {
        "windows.bioskbd.BiosKbd"
    }

    fn description(&self) -> &'static str {
        "Reads the keyboard buffer from Real Mode memory"
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![Requirement::new(
            "primary",
            "Physical memory layer to read",
            RequirementKind::TranslationLayer,
        )]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Any
    }

    fn columns(&self) -> Vec<Column> {
        vec![
            Column::string("AsciiChar"),
            Column::new("AsciiCode", ColumnType::UInt),
            Column::new("Scancode", ColumnType::UInt),
        ]
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let layer_name = physical_layer(config);
        // The state: two shift flags, the alt flag, the read and write buffer
        // pointers, then the buffer itself.
        let state = context
            .layers
            .read(&layer_name, DATA_AREA + KEYBOARD_STATE, STATE_BYTES, false)
            .map_err(|_| {
                VolatilityError::Other(
                    "Failed to read keyboard buffer, please check this is a physical memory image."
                        .to_string(),
                )
            })?;
        let mut grid = TreeGrid::new(self.columns());
        for (ascii, scancode) in buffer_entries(&state) {
            let character = if ascii.is_ascii_graphic() {
                ascii as char
            } else {
                '.'
            };
            grid.push(
                0,
                vec![
                    Value::string(character.to_string()),
                    Value::hex(ascii as u64),
                    Value::hex(scancode as u64),
                ],
            )?;
        }
        Ok(grid)
    }
}

/// The unread entries of the keyboard ring buffer, as the ASCII character
/// and the scan code that produced it, in the order they were typed.
fn buffer_entries(state: &[u8]) -> Vec<(u8, u8)> {
    let Some(read_pointer) = state.get(3..5) else {
        return Vec::new();
    };
    let read_pointer = u16::from_le_bytes([read_pointer[0], read_pointer[1]]);
    let Some(buffer) = state.get(7..7 + BUFFER_BYTES) else {
        return Vec::new();
    };

    // The buffer is circular, and the read pointer names where the oldest
    // unread entry begins; anything before it has been consumed. A pointer
    // outside the buffer leaves no place to start, so the whole buffer is
    // taken in order.
    let start = read_pointer.saturating_sub(BUFFER_OFFSET) as usize;
    let start = if start <= BUFFER_BYTES { start } else { 0 };
    let mut unringed = Vec::with_capacity(BUFFER_BYTES);
    unringed.extend_from_slice(&buffer[start..]);
    unringed.extend_from_slice(&buffer[..start]);
    unringed
        .chunks_exact(2)
        .filter(|pair| pair[0] != 0)
        .map(|pair| (pair[0], pair[1]))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A keyboard state holding the given (ASCII, scan code) pairs.
    fn state_with(read_pointer: u16, pairs: &[(u8, u8)]) -> Vec<u8> {
        let mut state = vec![0u8; STATE_BYTES];
        state[3..5].copy_from_slice(&read_pointer.to_le_bytes());
        for (index, (ascii, scancode)) in pairs.iter().enumerate() {
            state[7 + index * 2] = *ascii;
            state[8 + index * 2] = *scancode;
        }
        state
    }

    #[test]
    fn reads_a_ring_that_has_not_wrapped() {
        let state = state_with(BUFFER_OFFSET, &[(b'a', 0x1E), (b'b', 0x30), (0, 0)]);
        assert_eq!(buffer_entries(&state), vec![(b'a', 0x1E), (b'b', 0x30)]);
    }

    #[test]
    fn starts_reading_at_the_pointer_and_wraps_around() {
        // Four bytes into the buffer is the third pair; the entries from
        // there to the end come first, then those from the start.
        let mut pairs = vec![(0u8, 0u8); 16];
        pairs[0] = (b'a', 0x1E);
        pairs[1] = (b'b', 0x30);
        pairs[2] = (b'c', 0x2E);
        pairs[15] = (b'd', 0x20);
        let state = state_with(0x22, &pairs);
        assert_eq!(
            buffer_entries(&state),
            vec![(b'c', 0x2E), (b'd', 0x20), (b'a', 0x1E), (b'b', 0x30)]
        );
    }

    #[test]
    fn ignores_empty_slots_and_truncated_state() {
        let state = state_with(BUFFER_OFFSET, &[(0, 0), (0, 0)]);
        assert!(buffer_entries(&state).is_empty());
        assert!(buffer_entries(&[0u8; 4]).is_empty());
    }
}
