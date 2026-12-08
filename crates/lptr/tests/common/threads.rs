//! The count of the named threads of one process.
//!
//! A test that waits for the end of a log route counts the threads that
//! carry the route. The count reads the thread names from the kernel, so
//! it also sees the threads of a service in another process.

/// The extra places in the thread list buffer of the macOS reader.
///
/// The reader asks for the thread count first and for the list second.
/// The service can start a thread between the two calls. The kernel
/// then cuts the list at the buffer end. The margin keeps the cut away
/// from a leaked log thread.
#[cfg(target_os = "macos")]
const THREAD_LIST_MARGIN: usize = 32;

/// Count the threads of one process whose name starts with `prefix`.
///
/// Linux names each thread in `/proc/<pid>/task/<tid>/comm`. macOS
/// gives the name in the `pth_name` field of the thread info, which
/// the `libproc` crate reads. Any other target stops the test: a
/// silent count of zero would pass the leak assertion on every run.
///
/// Linux keeps the first 15 bytes of a thread name. A prefix of 15
/// bytes or fewer therefore gives the same count on both hosts.
#[allow(dead_code)]
pub fn named_threads(pid: i32, prefix: &str) -> usize {
    #[cfg(target_os = "linux")]
    {
        let dir = std::fs::read_dir(format!("/proc/{pid}/task"))
            .unwrap_or_else(|e| panic!("the task directory of process {pid} must open: {e}"));
        dir.flatten()
            .filter(|task| {
                std::fs::read_to_string(task.path().join("comm"))
                    .map(|comm| comm.trim_end().starts_with(prefix))
                    .unwrap_or(false)
            })
            .count()
    }
    #[cfg(target_os = "macos")]
    {
        use libproc::libproc::proc_pid::{ListThreads, listpidinfo, pidinfo};
        use libproc::libproc::task_info::TaskInfo;
        use libproc::libproc::thread_info::ThreadInfo;

        let task = pidinfo::<TaskInfo>(pid, 0)
            .unwrap_or_else(|e| panic!("the task info of process {pid} must be readable: {e}"));
        let places = task.pti_threadnum.max(0) as usize + THREAD_LIST_MARGIN;
        let threads = listpidinfo::<ListThreads>(pid, places)
            .unwrap_or_else(|e| panic!("the thread list of process {pid} must be readable: {e}"));
        threads
            .into_iter()
            .filter(|tid| {
                pidinfo::<ThreadInfo>(pid, *tid)
                    .map(|info| thread_name(&info.pth_name).starts_with(prefix))
                    .unwrap_or(false)
            })
            .count()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (pid, prefix);
        panic!("this target offers no thread name source; the leak check needs one");
    }
}

/// Read the name of one thread from its fixed C buffer.
///
/// The kernel writes the name and one NUL byte. The rest of the buffer
/// holds no name.
#[cfg(target_os = "macos")]
fn thread_name(raw: &[std::os::raw::c_char]) -> String {
    let bytes: Vec<u8> = raw
        .iter()
        .take_while(|byte| **byte != 0)
        .map(|byte| *byte as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}
