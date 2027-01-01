//! Низкоуровневые вызовы Windows API: права администратора, запуск с повышением,
//! ожидание завершения процесса, системный прокси (реестр + WinINet).

use std::ffi::OsString;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use core::ffi::c_void;

type Handle = *mut c_void;

fn wide(s: &str) -> Vec<u16> {
    OsString::from(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/* ============================================================
   Права администратора и перезапуск с повышением
   ============================================================ */

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(
        token: Handle,
        class: u32,
        info: *mut c_void,
        len: u32,
        ret_len: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn WaitForSingleObject(handle: Handle, ms: u32) -> u32;
    fn CloseHandle(handle: Handle) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: Handle,
        op: *const u16,
        file: *const u16,
        params: *const u16,
        dir: *const u16,
        show: i32,
    ) -> Handle;
}

/// Запущено ли приложение с правами администратора (проверка токена процесса).
pub fn is_admin() -> bool {
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION: u32 = 20; // TokenElevation
    unsafe {
        let mut token: Handle = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevated: u32 = 0;
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION,
            &mut elevated as *mut u32 as *mut c_void,
            4,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevated != 0
    }
}

/// Ждёт завершения процесса с указанным PID (не дольше timeout_ms).
pub fn wait_pid_exit(pid: u32, timeout_ms: u32) {
    const SYNCHRONIZE: u32 = 0x0010_0000;
    unsafe {
        let handle = OpenProcess(SYNCHRONIZE, 0, pid);
        if !handle.is_null() {
            WaitForSingleObject(handle, timeout_ms);
            CloseHandle(handle);
        } else {
            // Не удалось открыть процесс — ждём хотя бы немного, чтобы старый
            // экземпляр успел освободить мьютекс single-instance.
            std::thread::sleep(std::time::Duration::from_millis(600));
        }
    }
    std::thread::sleep(std::time::Duration::from_millis(120));
}

/// Запускает exe с параметрами через UAC (ShellExecuteW «runas»).
pub fn shell_execute_runas(exe: &Path, args: &str) -> Result<(), String> {
    let file = wide(&exe.to_string_lossy());
    let params = wide(args);
    let op = wide("runas");
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            1, // SW_SHOWNORMAL
        )
    } as isize;
    if rc > 32 {
        Ok(())
    } else if rc == 5 {
        Err("Запуск от имени администратора отменён".into())
    } else {
        Err(format!(
            "Не удалось запросить права администратора (код {rc})"
        ))
    }
}

/* ============================================================
   Системный прокси: HKCU\...\Internet Settings + WinINet
   ============================================================ */

const HKEY_CURRENT_USER: Handle = -2147483647i32 as isize as Handle;
const KEY_READ_WRITE: u32 = 0x0001 | 0x0002; // KEY_QUERY_VALUE | KEY_SET_VALUE
const REG_SZ: u32 = 1;
const REG_DWORD: u32 = 4;
const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_SUCCESS: i32 = 0;
const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
const INTERNET_OPTION_REFRESH: u32 = 37;

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(
        hkey: Handle,
        subkey: *const u16,
        options: u32,
        sam: u32,
        result: *mut Handle,
    ) -> i32;
    fn RegQueryValueExW(
        hkey: Handle,
        name: *const u16,
        reserved: *mut u32,
        typ: *mut u32,
        data: *mut u8,
        size: *mut u32,
    ) -> i32;
    fn RegSetValueExW(
        hkey: Handle,
        name: *const u16,
        reserved: u32,
        typ: u32,
        data: *const u8,
        size: u32,
    ) -> i32;
    fn RegDeleteValueW(hkey: Handle, name: *const u16) -> i32;
    fn RegCloseKey(hkey: Handle) -> i32;
}

#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(
        h_internet: Handle,
        option: u32,
        buffer: *mut c_void,
        length: u32,
    ) -> i32;
}

/// Значения параметров системного прокси в реестре.
#[derive(Debug, Clone, Default)]
pub struct ProxyReg {
    pub enable: Option<u32>,
    pub server: Option<String>,
    pub override_list: Option<String>,
}

fn proxy_key() -> Vec<u16> {
    wide("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings")
}

fn open_proxy_key() -> Result<Handle, String> {
    let sub = proxy_key();
    let mut key: Handle = std::ptr::null_mut();
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            0,
            KEY_READ_WRITE,
            &mut key,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("реестр: код {rc}"));
    }
    Ok(key)
}

unsafe fn query_string(key: Handle, name: &str) -> Result<Option<String>, String> {
    let n = wide(name);
    let mut typ: u32 = 0;
    let mut size: u32 = 0;
    let rc = RegQueryValueExW(
        key,
        n.as_ptr(),
        std::ptr::null_mut(),
        &mut typ,
        std::ptr::null_mut(),
        &mut size,
    );
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if rc != ERROR_SUCCESS {
        return Err(format!("реестр ({name}): код {rc}"));
    }
    if size == 0 {
        return Ok(Some(String::new()));
    }
    let mut buf = vec![0u8; size as usize + 2];
    let mut typ2: u32 = 0;
    let mut size2 = buf.len() as u32;
    let rc = RegQueryValueExW(
        key,
        n.as_ptr(),
        std::ptr::null_mut(),
        &mut typ2,
        buf.as_mut_ptr(),
        &mut size2,
    );
    if rc != ERROR_SUCCESS {
        return Err(format!("реестр ({name}): код {rc}"));
    }
    let bytes = &buf[..(size2 as usize).min(buf.len())];
    let mut units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    Ok(Some(String::from_utf16_lossy(&units)))
}

unsafe fn query_dword(key: Handle, name: &str) -> Result<Option<u32>, String> {
    let n = wide(name);
    let mut typ: u32 = 0;
    let mut value: u32 = 0;
    let mut size: u32 = 4;
    let rc = RegQueryValueExW(
        key,
        n.as_ptr(),
        std::ptr::null_mut(),
        &mut typ,
        &mut value as *mut u32 as *mut u8,
        &mut size,
    );
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if rc != ERROR_SUCCESS {
        return Err(format!("реестр ({name}): код {rc}"));
    }
    Ok(Some(value))
}

unsafe fn set_dword(key: Handle, name: &str, value: u32) -> Result<(), String> {
    let n = wide(name);
    let rc = RegSetValueExW(
        key,
        n.as_ptr(),
        0,
        REG_DWORD,
        &value as *const u32 as *const u8,
        4,
    );
    if rc != ERROR_SUCCESS {
        return Err(format!("реестр ({name}): код {rc}"));
    }
    Ok(())
}

unsafe fn set_string(key: Handle, name: &str, value: &str) -> Result<(), String> {
    let n = wide(name);
    let v = wide(value);
    let rc = RegSetValueExW(
        key,
        n.as_ptr(),
        0,
        REG_SZ,
        v.as_ptr() as *const u8,
        (v.len() * 2) as u32,
    );
    if rc != ERROR_SUCCESS {
        return Err(format!("реестр ({name}): код {rc}"));
    }
    Ok(())
}

unsafe fn delete_value(key: Handle, name: &str) -> Result<(), String> {
    let n = wide(name);
    let rc = RegDeleteValueW(key, n.as_ptr());
    if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(format!("реестр ({name}): код {rc}"))
    }
}

/// Читает текущие параметры системного прокси пользователя.
pub fn read_proxy_reg() -> Result<ProxyReg, String> {
    unsafe {
        let key = open_proxy_key()?;
        let res = (|| {
            Ok(ProxyReg {
                enable: query_dword(key, "ProxyEnable")?,
                server: query_string(key, "ProxyServer")?,
                override_list: query_string(key, "ProxyOverride")?,
            })
        })();
        RegCloseKey(key);
        res
    }
}

/// Записывает параметры системного прокси (None — удалить значение).
pub fn write_proxy_reg(state: &ProxyReg) -> Result<(), String> {
    unsafe {
        let key = open_proxy_key()?;
        let res = (|| {
            match state.enable {
                Some(v) => set_dword(key, "ProxyEnable", v)?,
                None => delete_value(key, "ProxyEnable")?,
            }
            match &state.server {
                Some(v) => set_string(key, "ProxyServer", v)?,
                None => delete_value(key, "ProxyServer")?,
            }
            match &state.override_list {
                Some(v) => set_string(key, "ProxyOverride", v)?,
                None => delete_value(key, "ProxyOverride")?,
            }
            Ok(())
        })();
        RegCloseKey(key);
        res
    }
}

/// Сообщает WinINet и системе об изменении параметров прокси.
pub fn notify_internet_settings_changed() {
    unsafe {
        let _ = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        let _ = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );
    }
}
