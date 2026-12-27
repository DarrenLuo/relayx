//! GB/T 32960.3-2016 binary NEV telemetry decoder for realtime (`0x02`) and reissue (`0x03`) frames.
//!
//! Decodes the 6-byte collection timestamp followed by standard GB/T 32960.3 information units:
//! - `0x01` Whole-vehicle data (20 bytes)
//! - `0x02` Drive motor data (`count` + 12 bytes per motor)
//! - `0x05` Vehicle GPS location data (9 bytes)
//! - `0x06` Extremum data (14 bytes)
//! - `0x07` Alarm data (level, 32-bit generic flags, and 4 bounded fault-code lists)
//!
//! Unknown or vendor-specific unit types stop parsing cleanly and record the trailing byte count
//! so already-decoded units are preserved without panicking or dropping valid frames.

use crate::bridge::GatewayError;
use serde::{Deserialize, Serialize};

/// GB/T 32960.3 information unit type: Whole-vehicle data (`0x01`).
pub const UNIT_VEHICLE: u8 = 0x01;
/// GB/T 32960.3 information unit type: Drive motor data (`0x02`).
pub const UNIT_DRIVE_MOTOR: u8 = 0x02;
/// GB/T 32960.3 information unit type: Vehicle GPS location data (`0x05`).
pub const UNIT_LOCATION: u8 = 0x05;
/// GB/T 32960.3 information unit type: Extremum data (`0x06`).
pub const UNIT_EXTREMUM: u8 = 0x06;
/// GB/T 32960.3 information unit type: Alarm data (`0x07`).
pub const UNIT_ALARM: u8 = 0x07;

/// 6-byte GB/T 32960 collection timestamp (`YY MM DD hh mm ss`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GbtTimestamp {
    /// Four-digit year (`2000 + raw_year`).
    pub year: u16,
    /// Month (`1..=12`).
    pub month: u8,
    /// Day of month (`1..=31`).
    pub day: u8,
    /// Hour (`0..=23`).
    pub hour: u8,
    /// Minute (`0..=59`).
    pub minute: u8,
    /// Second (`0..=59`).
    pub second: u8,
}

/// Decoded GB/T 32960.3 information unit `0x01` (whole-vehicle telemetry, 20 bytes).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VehicleData {
    /// Vehicle operating status (`1`=started, `2`=stopped, `3`=other, `0xFE`=error, `0xFF`=invalid).
    pub vehicle_status: u8,
    /// Charging status (`1`=park-charge, `2`=drive-charge, `3`=uncharged, `4`=complete).
    pub charge_status: u8,
    /// Propulsion mode (`1`=pure EV, `2`=hybrid, `3`=fuel).
    pub run_mode: u8,
    /// Vehicle speed in km/h (`0.1 km/h` resolution; `None` if `0xFFFE`/`0xFFFF`).
    pub speed_kmh: Option<f32>,
    /// Accumulated odometer in km (`0.1 km` resolution; `None` if `0xFFFFFFFE`/`0xFFFFFFFF`).
    pub odometer_km: Option<f64>,
    /// Pack total voltage in volts (`0.1 V` resolution).
    pub total_voltage_v: Option<f32>,
    /// Pack total current in amperes (`0.1 A` resolution, `-1000.0 A` offset).
    pub total_current_a: Option<f32>,
    /// Battery state of charge (`0..=100%`).
    pub soc_pct: Option<u8>,
    /// DC-DC converter status (`1`=working, `2`=disconnected).
    pub dc_dc_status: u8,
    /// Raw gear byte (bit 5: drive force, bit 4: brake force, bits 0..3: gear code).
    pub gear: u8,
    /// Insulation resistance in kOhm (`0..=60000`).
    pub insulation_kohm: u16,
    /// Accelerator pedal travel percentage (`0..=100%`).
    pub accel_pedal_pct: Option<u8>,
    /// Brake pedal state (`0..=100%` or `101` for active brake without stroke).
    pub brake_pedal_pct: Option<u8>,
}

/// Decoded single drive motor record from unit `0x02` (12 bytes per motor).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DriveMotorData {
    /// Drive motor sequence index (`1..=253`).
    pub seq: u8,
    /// Motor status (`1`=consuming, `2`=generating, `3`=off, `4`=ready).
    pub status: u8,
    /// Motor controller temperature in degrees Celsius (`raw - 40`).
    pub controller_temp_c: Option<i16>,
    /// Motor speed in RPM (`raw - 20000`).
    pub rpm: Option<i32>,
    /// Motor torque in N·m (`raw * 0.1 - 2000.0`).
    pub torque_nm: Option<f32>,
    /// Drive motor temperature in degrees Celsius (`raw - 40`).
    pub motor_temp_c: Option<i16>,
    /// Motor controller input voltage in volts (`0.1 V` resolution).
    pub controller_voltage_v: Option<f32>,
    /// Motor controller DC bus current in amperes (`raw * 0.1 - 1000.0`).
    pub controller_dc_current_a: Option<f32>,
}

/// Decoded GB/T 32960.3 information unit `0x05` (GPS vehicle location, 9 bytes).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocationData {
    /// Raw location status bitmask.
    pub status: u8,
    /// Whether the GNSS fix is valid (status bit 0 == `0`).
    pub valid: bool,
    /// Whether latitude is in the Southern hemisphere (status bit 1 == `1`).
    pub south: bool,
    /// Whether longitude is in the Western hemisphere (status bit 2 == `1`).
    pub west: bool,
    /// Signed longitude in decimal degrees (negative for West).
    pub longitude: f64,
    /// Signed latitude in decimal degrees (negative for South).
    pub latitude: f64,
}

/// Decoded GB/T 32960.3 information unit `0x06` (battery extremum values, 14 bytes).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtremumData {
    /// Subsystem index containing the maximum cell voltage.
    pub max_volt_subsys: u8,
    /// Cell index with the maximum voltage.
    pub max_volt_cell: u8,
    /// Maximum battery cell voltage in volts (`0.001 V` resolution).
    pub max_cell_voltage_v: Option<f32>,
    /// Subsystem index containing the minimum cell voltage.
    pub min_volt_subsys: u8,
    /// Cell index with the minimum voltage.
    pub min_volt_cell: u8,
    /// Minimum battery cell voltage in volts (`0.001 V` resolution).
    pub min_cell_voltage_v: Option<f32>,
    /// Subsystem index containing the maximum temperature probe.
    pub max_temp_subsys: u8,
    /// Probe index with the maximum temperature.
    pub max_temp_probe: u8,
    /// Maximum temperature in degrees Celsius (`raw - 40`).
    pub max_temp_c: Option<i16>,
    /// Subsystem index containing the minimum temperature probe.
    pub min_temp_subsys: u8,
    /// Probe index with the minimum temperature.
    pub min_temp_probe: u8,
    /// Minimum temperature in degrees Celsius (`raw - 40`).
    pub min_temp_c: Option<i16>,
}

/// Decoded GB/T 32960.3 information unit `0x07` (alarm summary and fault lists).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlarmData {
    /// Highest active alarm level (`0`=none, `1..=3`=severity).
    pub max_alarm_level: u8,
    /// 32-bit generic GB/T 32960 alarm flag bitmask.
    pub alarm_flags: u32,
    /// Rechargeable energy storage system (ESS) fault codes.
    pub ess_fault_codes: Vec<u32>,
    /// Drive motor fault codes.
    pub motor_fault_codes: Vec<u32>,
    /// Engine fault codes.
    pub engine_fault_codes: Vec<u32>,
    /// Other system fault codes.
    pub other_fault_codes: Vec<u32>,
}

/// Full structured telemetry payload decoded from a GB/T 32960.3 realtime/reissue frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Gbt32960Telemetry {
    /// 6-byte collection timestamp from the head of the frame payload.
    pub timestamp: GbtTimestamp,
    /// Whole-vehicle data unit (`0x01`), when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vehicle: Option<VehicleData>,
    /// Drive motor data records (`0x02`), when present.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drive_motors: Vec<DriveMotorData>,
    /// Vehicle GPS location unit (`0x05`), when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<LocationData>,
    /// Battery voltage/temperature extremum unit (`0x06`), when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extremum: Option<ExtremumData>,
    /// Alarm level and fault code unit (`0x07`), when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alarm: Option<AlarmData>,
    /// First unsupported/custom information unit ID encountered, if parsing stopped early.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unknown_unit_type: Option<u8>,
    /// Trailing byte count left unparsed after an unsupported unit ID.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unparsed_bytes: usize,
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

/// Decode a GB/T 32960.3 realtime (`0x02`) or reissue (`0x03`) unencrypted payload.
pub fn decode_telemetry_payload(payload: &[u8]) -> Result<Gbt32960Telemetry, GatewayError> {
    if payload.len() < 6 {
        return Err(GatewayError::Protocol(
            "GB/T 32960 telemetry payload shorter than 6-byte timestamp".into(),
        ));
    }
    let timestamp = GbtTimestamp {
        year: 2000 + u16::from(payload[0]),
        month: payload[1],
        day: payload[2],
        hour: payload[3],
        minute: payload[4],
        second: payload[5],
    };
    let mut telemetry = Gbt32960Telemetry {
        timestamp,
        vehicle: None,
        drive_motors: Vec::new(),
        location: None,
        extremum: None,
        alarm: None,
        unknown_unit_type: None,
        unparsed_bytes: 0,
    };

    let mut pos = 6usize;
    while pos < payload.len() {
        let unit_type = payload[pos];
        pos += 1;
        match unit_type {
            UNIT_VEHICLE => telemetry.vehicle = Some(decode_vehicle_unit(payload, &mut pos)?),
            UNIT_DRIVE_MOTOR => telemetry.drive_motors = decode_drive_motors(payload, &mut pos)?,
            UNIT_LOCATION => telemetry.location = Some(decode_location_unit(payload, &mut pos)?),
            UNIT_EXTREMUM => telemetry.extremum = Some(decode_extremum_unit(payload, &mut pos)?),
            UNIT_ALARM => telemetry.alarm = Some(decode_alarm_unit(payload, &mut pos)?),
            other => {
                telemetry.unknown_unit_type = Some(other);
                telemetry.unparsed_bytes = payload.len().saturating_sub(pos);
                break;
            }
        }
    }

    Ok(telemetry)
}

fn take_slice<'a>(buf: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], GatewayError> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| GatewayError::Protocol("GB/T 32960 telemetry offset overflow".into()))?;
    if end > buf.len() {
        return Err(GatewayError::Protocol(format!(
            "GB/T 32960 telemetry truncated: need {} bytes at {}, have {}",
            len,
            *pos,
            buf.len().saturating_sub(*pos)
        )));
    }
    let out = &buf[*pos..end];
    *pos = end;
    Ok(out)
}

fn read_u16_be(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn read_u32_be(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn opt_u8(raw: u8) -> Option<u8> {
    (raw != 0xFE && raw != 0xFF).then_some(raw)
}

fn opt_temp_c(raw: u8) -> Option<i16> {
    opt_u8(raw).map(|v| i16::from(v) - 40)
}

fn opt_u16_scaled(raw: u16, scale: f32, offset: f32) -> Option<f32> {
    (raw != 0xFFFE && raw != 0xFFFF).then_some((f32::from(raw) * scale) + offset)
}

fn decode_vehicle_unit(buf: &[u8], pos: &mut usize) -> Result<VehicleData, GatewayError> {
    let b = take_slice(buf, pos, 20)?;
    let speed = opt_u16_scaled(read_u16_be(&b[3..5]), 0.1, 0.0);
    let odo_raw = read_u32_be(&b[5..9]);
    let odometer_km =
        (odo_raw != 0xFFFF_FFFE && odo_raw != 0xFFFF_FFFF).then_some(f64::from(odo_raw) * 0.1);
    Ok(VehicleData {
        vehicle_status: b[0],
        charge_status: b[1],
        run_mode: b[2],
        speed_kmh: speed,
        odometer_km,
        total_voltage_v: opt_u16_scaled(read_u16_be(&b[9..11]), 0.1, 0.0),
        total_current_a: opt_u16_scaled(read_u16_be(&b[11..13]), 0.1, -1000.0),
        soc_pct: opt_u8(b[13]),
        dc_dc_status: b[14],
        gear: b[15],
        insulation_kohm: read_u16_be(&b[16..18]),
        accel_pedal_pct: opt_u8(b[18]),
        brake_pedal_pct: opt_u8(b[19]),
    })
}

fn decode_drive_motors(buf: &[u8], pos: &mut usize) -> Result<Vec<DriveMotorData>, GatewayError> {
    let count_byte = take_slice(buf, pos, 1)?[0];
    if count_byte == 0xFE || count_byte == 0xFF {
        return Ok(Vec::new());
    }
    let count = usize::from(count_byte);
    let max_fit = buf.len().saturating_sub(*pos) / 12;
    let mut motors = Vec::with_capacity(count.min(max_fit));
    for _ in 0..count {
        let b = take_slice(buf, pos, 12)?;
        let rpm_raw = read_u16_be(&b[3..5]);
        let rpm = (rpm_raw != 0xFFFE && rpm_raw != 0xFFFF).then_some(i32::from(rpm_raw) - 20_000);
        motors.push(DriveMotorData {
            seq: b[0],
            status: b[1],
            controller_temp_c: opt_temp_c(b[2]),
            rpm,
            torque_nm: opt_u16_scaled(read_u16_be(&b[5..7]), 0.1, -2000.0),
            motor_temp_c: opt_temp_c(b[7]),
            controller_voltage_v: opt_u16_scaled(read_u16_be(&b[8..10]), 0.1, 0.0),
            controller_dc_current_a: opt_u16_scaled(read_u16_be(&b[10..12]), 0.1, -1000.0),
        });
    }
    Ok(motors)
}

fn decode_location_unit(buf: &[u8], pos: &mut usize) -> Result<LocationData, GatewayError> {
    let b = take_slice(buf, pos, 9)?;
    let status = b[0];
    let valid = (status & 0x01) == 0;
    let south = (status & 0x02) != 0;
    let west = (status & 0x04) != 0;
    let lon_abs = f64::from(read_u32_be(&b[1..5])) * 1e-6;
    let lat_abs = f64::from(read_u32_be(&b[5..9])) * 1e-6;
    Ok(LocationData {
        status,
        valid,
        south,
        west,
        longitude: if west { -lon_abs } else { lon_abs },
        latitude: if south { -lat_abs } else { lat_abs },
    })
}

fn decode_extremum_unit(buf: &[u8], pos: &mut usize) -> Result<ExtremumData, GatewayError> {
    let b = take_slice(buf, pos, 14)?;
    Ok(ExtremumData {
        max_volt_subsys: b[0],
        max_volt_cell: b[1],
        max_cell_voltage_v: opt_u16_scaled(read_u16_be(&b[2..4]), 0.001, 0.0),
        min_volt_subsys: b[4],
        min_volt_cell: b[5],
        min_cell_voltage_v: opt_u16_scaled(read_u16_be(&b[6..8]), 0.001, 0.0),
        max_temp_subsys: b[8],
        max_temp_probe: b[9],
        max_temp_c: opt_temp_c(b[10]),
        min_temp_subsys: b[11],
        min_temp_probe: b[12],
        min_temp_c: opt_temp_c(b[13]),
    })
}

fn decode_alarm_unit(buf: &[u8], pos: &mut usize) -> Result<AlarmData, GatewayError> {
    let hdr = take_slice(buf, pos, 5)?;
    let max_alarm_level = hdr[0];
    let alarm_flags = read_u32_be(&hdr[1..5]);
    let ess_fault_codes = decode_fault_list(buf, pos)?;
    let motor_fault_codes = decode_fault_list(buf, pos)?;
    let engine_fault_codes = decode_fault_list(buf, pos)?;
    let other_fault_codes = decode_fault_list(buf, pos)?;
    Ok(AlarmData {
        max_alarm_level,
        alarm_flags,
        ess_fault_codes,
        motor_fault_codes,
        engine_fault_codes,
        other_fault_codes,
    })
}

fn decode_fault_list(buf: &[u8], pos: &mut usize) -> Result<Vec<u32>, GatewayError> {
    let count_byte = take_slice(buf, pos, 1)?[0];
    if count_byte == 0 || count_byte == 0xFE || count_byte == 0xFF {
        return Ok(Vec::new());
    }
    let count = usize::from(count_byte);
    let max_fit = buf.len().saturating_sub(*pos) / 4;
    let mut codes = Vec::with_capacity(count.min(max_fit));
    for _ in 0..count {
        let raw = take_slice(buf, pos, 4)?;
        codes.push(read_u32_be(raw));
    }
    Ok(codes)
}
