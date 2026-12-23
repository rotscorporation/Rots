//! Escritura atómica a prueba de caídas del sistema (Crash-Safe Atomic File Writer).

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use rots_crypto_hash::{hash512, Hash512};

use crate::error::StorageError;

/// Utilidad para escrituras atómicas en disco con verificación de integridad BLAKE3-512
/// y sincronización física tanto del archivo como del directorio padre.
pub struct AtomicFile;

impl AtomicFile {
    /// Sincroniza el directorio padre en sistemas POSIX para hacer durable el `rename` ante cortes eléctricos.
    fn sync_parent_dir(path: &Path) -> Result<(), StorageError> {
        #[cfg(unix)]
        {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    let dir = File::open(parent)?;
                    dir.sync_all()?;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = path;
        }
        Ok(())
    }

    /// Escribe datos a un archivo de forma estrictamente atómica:
    /// 1. Escribe a un archivo temporal único.
    /// 2. Llama a `sync_all()` sobre el archivo temporal.
    /// 3. Renombra atómicamente al destino final.
    /// 4. Ejecuta `fsync` sobre el directorio padre (POSIX) para durabilidad del `rename`.
    pub fn write_atomic<P: AsRef<Path>>(path: P, data: &[u8]) -> Result<(), StorageError> {
        Self::write_atomic_inner(path.as_ref(), data, false)
    }

    /// Variante con permisos restringidos (`0600` en Unix) para archivos con material criptográfico sensible.
    pub fn write_atomic_restricted<P: AsRef<Path>>(path: P, data: &[u8]) -> Result<(), StorageError> {
        Self::write_atomic_inner(path.as_ref(), data, true)
    }

    fn write_atomic_inner(
        final_path: &Path,
        data: &[u8],
        #[allow(unused_variables)] restricted: bool,
    ) -> Result<(), StorageError> {
        if let Some(parent) = final_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let pid = std::process::id();
        let ts_nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();

        // AUD7-M08: Entropía temporal + reintento acotado ante `AlreadyExists` (evita colisión tras crash en PID 1).
        let (mut tmp_path, mut file) = {
            let mut opened = None;
            let mut last_err = None;
            for _ in 0..16 {
                let count = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let candidate = PathBuf::from(format!(
                    "{}.{}_{}_{}.tmp",
                    final_path.display(),
                    pid,
                    ts_nanos,
                    count
                ));
                let res = {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        let mut opts = fs::OpenOptions::new();
                        opts.write(true).create_new(true);
                        if restricted {
                            opts.mode(0o600);
                        }
                        opts.open(&candidate)
                    }
                    #[cfg(not(unix))]
                    {
                        fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .open(&candidate)
                    }
                };
                match res {
                    Ok(f) => {
                        opened = Some((candidate, f));
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(e) => return Err(StorageError::from(e)),
                }
            }
            match opened {
                Some(pair) => pair,
                None => {
                    return Err(StorageError::from(last_err.unwrap_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::AlreadyExists,
                            "No se pudo asignar archivo temporal único para AtomicFile",
                        )
                    })));
                }
            }
        };

        let write_result = (|| -> Result<(), StorageError> {
            let _ = &mut tmp_path;
            #[cfg(windows)]
            if restricted {
                Self::restrict_windows_acl(&tmp_path)?;
            }
            file.write_all(data)?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(err) = fs::rename(&tmp_path, final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }

        #[cfg(windows)]
        if restricted {
            Self::restrict_windows_acl(final_path)?;
        }

        Self::sync_parent_dir(final_path)?;
        Ok(())
    }

    /// Aplica una DACL NTFS protegida en Windows que concede acceso exclusivo al SID del usuario actual.
    #[cfg(windows)]
    fn restrict_windows_acl(path: &Path) -> Result<(), StorageError> {
        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt;

        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_USER: u32 = 1;
        const SDDL_REVISION_1: u32 = 1;
        const SE_FILE_OBJECT: u32 = 1;
        const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
        const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

        #[repr(C)]
        struct SidAndAttributes {
            sid: *mut c_void,
            attributes: u32,
        }

        #[repr(C)]
        struct TokenUser {
            user: SidAndAttributes,
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> *mut c_void;
            fn CloseHandle(h: *mut c_void) -> i32;
            fn LocalFree(hmem: *mut c_void) -> *mut c_void;
        }

        #[link(name = "advapi32")]
        extern "system" {
            fn OpenProcessToken(
                process_handle: *mut c_void,
                desired_access: u32,
                token_handle: *mut *mut c_void,
            ) -> i32;
            fn GetTokenInformation(
                token_handle: *mut c_void,
                token_info_class: u32,
                token_info: *mut c_void,
                token_info_len: u32,
                return_len: *mut u32,
            ) -> i32;
            fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
            fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
                string_sd: *const u16,
                revision: u32,
                security_descriptor: *mut *mut c_void,
                security_descriptor_size: *mut u32,
            ) -> i32;
            fn GetSecurityDescriptorDacl(
                sd: *mut c_void,
                dacl_present: *mut i32,
                dacl: *mut *mut c_void,
                dacl_defaulted: *mut i32,
            ) -> i32;
            fn SetNamedSecurityInfoW(
                object_name: *const u16,
                object_type: u32,
                security_info: u32,
                owner: *mut c_void,
                group: *mut c_void,
                dacl: *mut c_void,
                sacl: *mut c_void,
            ) -> u32;
        }

        unsafe {
            let mut token: *mut c_void = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(StorageError::Io(std::io::Error::last_os_error()));
            }
            let mut needed: u32 = 0;
            GetTokenInformation(token, TOKEN_USER, std::ptr::null_mut(), 0, &mut needed);
            if needed == 0 {
                CloseHandle(token);
                return Err(StorageError::Io(std::io::Error::last_os_error()));
            }
            let mut buf = vec![0u8; needed as usize];
            let ok = GetTokenInformation(
                token,
                TOKEN_USER,
                buf.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            );
            CloseHandle(token);
            if ok == 0 {
                return Err(StorageError::Io(std::io::Error::last_os_error()));
            }
            let token_user = &*(buf.as_ptr() as *const TokenUser);
            let mut sid_wstr: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(token_user.user.sid, &mut sid_wstr) == 0 || sid_wstr.is_null() {
                return Err(StorageError::Io(std::io::Error::last_os_error()));
            }
            let mut len = 0usize;
            while *sid_wstr.add(len) != 0 {
                len += 1;
            }
            let sid_string = String::from_utf16_lossy(std::slice::from_raw_parts(sid_wstr, len));
            LocalFree(sid_wstr as *mut c_void);

            // DACL protegida (sin herencia) que otorga Full Access solo al usuario actual
            let sddl = format!("D:P(A;;FA;;;{})", sid_string);
            let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
            let mut sd: *mut c_void = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            ) == 0
                || sd.is_null()
            {
                return Err(StorageError::Io(std::io::Error::last_os_error()));
            }

            let mut dacl_present: i32 = 0;
            let mut dacl: *mut c_void = std::ptr::null_mut();
            let mut dacl_defaulted: i32 = 0;
            if GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) == 0
                || dacl_present == 0
            {
                LocalFree(sd);
                return Err(StorageError::Io(std::io::Error::last_os_error()));
            }

            let path_wide: Vec<u16> = path
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let status = SetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            );
            LocalFree(sd);
            if status != 0 {
                return Err(StorageError::Io(std::io::Error::from_raw_os_error(
                    status as i32,
                )));
            }
        }
        Ok(())
    }

    /// Escribe datos precedidos por su suma de comprobación BLAKE3-512 (64 bytes).
    pub fn write_with_checksum<P: AsRef<Path>>(path: P, payload: &[u8]) -> Result<(), StorageError> {
        let checksum = hash512(payload);
        let mut buffer = Vec::with_capacity(64 + payload.len());
        buffer.extend_from_slice(checksum.as_bytes());
        buffer.extend_from_slice(payload);
        Self::write_atomic(path, &buffer)
    }

    /// Escribe datos precedidos por su suma de comprobación BLAKE3-512 (64 bytes)
    /// con permisos de archivo restringidos (`0600` en Unix) para material criptográfico sensible.
    pub fn write_with_checksum_restricted<P: AsRef<Path>>(
        path: P,
        payload: &[u8],
    ) -> Result<(), StorageError> {
        let checksum = hash512(payload);
        let mut buffer = Vec::with_capacity(64 + payload.len());
        buffer.extend_from_slice(checksum.as_bytes());
        buffer.extend_from_slice(payload);
        Self::write_atomic_restricted(path, &buffer)
    }

    /// Lee un archivo validando rigurosamente que el contenido coincida con su suma de comprobación BLAKE3-512.
    pub fn read_with_checksum<P: AsRef<Path>>(path: P) -> Result<Vec<u8>, StorageError> {
        let mut file = File::open(path)?;
        let mut buffer = Vec::new();
        file.read_to_end(&mut buffer)?;

        if buffer.len() < 64 {
            return Err(StorageError::SerializationError(
                "Archivo corrupto: longitud insuficiente para cabecera de checksum".into(),
            ));
        }

        let stored_checksum = Hash512::try_from_slice(&buffer[..64])
            .map_err(|e| StorageError::SerializationError(e.to_string()))?;
        let payload = &buffer[64..];
        let calculated_checksum = hash512(payload);

        if stored_checksum != calculated_checksum {
            return Err(StorageError::ChecksumMismatch {
                expected: Box::new(stored_checksum),
                actual: Box::new(calculated_checksum),
            });
        }

        Ok(payload.to_vec())
    }
}
