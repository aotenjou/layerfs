//! Deferred kernel enumeration and exact descriptor release.
use super::{
    accounting::Opcode,
    failure::{failed, KernelInput},
    reply::TTL,
    terminal, KernelFilesystem,
};
use crate::{attributes::Identity, RequestDisposition};
use fuser::{
    Errno, FileAttr, FileHandle, FileType, Generation, INodeNo, ReplyDirectory, ReplyDirectoryPlus,
    ReplyEmpty, Request,
};
use layerfs_content::object::inode_leaf::InodeKind;
use layerfs_overlay::KernelMount;
use layerfs_vfs::{
    ports::mount::{Fence, ServiceError},
    requests::{DirectoryStep, DirectoryStream},
    KernelDirectoryBudget,
};
use std::{ffi::OsStr, io, os::unix::ffi::OsStrExt};

/// Pinned `fuse_dirent` header bytes (two `u64`s and two `u32`s); entries pad to 8.
const DIRENT_HEADER: usize = 24;
/// Pinned `fuse_direntplus` header bytes (`fuse_entry_out` 128 B + `fuse_dirent` 24 B);
/// both full entries and `add_entry_only` entries pad to 8.
const DIRENTPLUS_HEADER: usize = 152;

impl KernelFilesystem {
    pub(super) fn read_directory(
        &self,
        req: &Request,
        inode: INodeNo,
        handle: FileHandle,
        offset: u64,
        reply: ReplyDirectory,
    ) {
        let Some((permit, reply)) =
            self.receive_reply(Opcode::Readdir, 0, reply, ReplyDirectory::error)
        else {
            return;
        };
        let mount = self.queue.identity();
        let services = self.services.clone();
        let fence = self.fence.clone();
        let identity = self.identity;
        let request = req.unique().0;
        let reply_cap = reply.capacity().min(layerfs_overlay::READ_WINDOW);
        let dot_size = (DIRENT_HEADER + 2).next_multiple_of(8);
        let initial_dots = match offset {
            0 => 2 * dot_size,
            1 => dot_size,
            _ => 0,
        };
        let initial_budget = KernelDirectoryBudget {
            bytes: reply_cap.saturating_sub(initial_dots),
            entry_overhead: DIRENT_HEADER,
            align: 8,
        };
        self.serve(
            permit,
            Box::pin(async move {
                let input = KernelInput::Directory {
                    inode: inode.0,
                    handle: handle.0,
                    offset,
                };
                let prepared = async {
                    let serial = identity
                        .serial(inode)
                        .map_err(|error| io::Error::from_raw_os_error(error.code()))?;
                    let services = services.request(&fence)?;
                    Ok::<_, ServiceError>(
                        DirectoryStream::prepare_with_budget(
                            services,
                            mount,
                            request,
                            serial,
                            handle.0,
                            offset,
                            false,
                            Some(initial_budget),
                        )
                        .await,
                    )
                }
                .await;
                match prepared {
                    Ok(Ok(stream)) => enumerate(reply, reply_cap, stream, identity, &fence).await,
                    // An offset from before the handle's last rewind: the
                    // visit recorded nothing and nothing is retained.
                    Ok(Err(failure)) if failure.rewound() => {
                        reply.error(Errno::EINVAL);
                        RequestDisposition::Complete
                    }
                    // The open directory's serial was dropped by an install:
                    // this request alone answers ESTALE.
                    Ok(Err(failure)) if failure.stale() => {
                        reply.error(Errno::ESTALE);
                        terminal::directory(&fence, failure).await
                    }
                    // The typed failure still owns whatever was acquired.
                    Ok(Err(failure)) if failure.fenced() => {
                        reply.error(terminal::STOPPED);
                        terminal::directory(&fence, failure).await
                    }
                    Ok(Err(failure)) => {
                        reply.error(Errno::EIO);
                        failed(request, mount, input, Box::new(failure))
                    }
                    Err(error) => {
                        reply.error(Errno::EIO);
                        failed(request, mount, input, error)
                    }
                }
            }),
        );
    }
    pub(super) fn read_directory_plus(
        &self,
        req: &Request,
        inode: INodeNo,
        handle: FileHandle,
        offset: u64,
        reply: ReplyDirectoryPlus,
    ) {
        let Some((permit, reply)) =
            self.receive_reply(Opcode::Readdirplus, 0, reply, ReplyDirectoryPlus::error)
        else {
            return;
        };
        let mount = self.queue.identity();
        let services = self.services.clone();
        let fence = self.fence.clone();
        let identity = self.identity;
        let request = req.unique().0;
        let reply_cap = reply.capacity().min(layerfs_overlay::READ_WINDOW);
        let dot_size = (DIRENTPLUS_HEADER + 2).next_multiple_of(8);
        let initial_dots = match offset {
            0 => 2 * dot_size,
            1 => dot_size,
            _ => 0,
        };
        let initial_budget = KernelDirectoryBudget {
            bytes: reply_cap.saturating_sub(initial_dots),
            entry_overhead: DIRENTPLUS_HEADER,
            align: 8,
        };
        self.serve(
            permit,
            Box::pin(async move {
                let input = KernelInput::Directory {
                    inode: inode.0,
                    handle: handle.0,
                    offset,
                };
                let prepared = async {
                    let serial = identity
                        .serial(inode)
                        .map_err(|error| io::Error::from_raw_os_error(error.code()))?;
                    let services = services.request(&fence)?;
                    Ok::<_, ServiceError>(
                        DirectoryStream::prepare_with_budget(
                            services,
                            mount,
                            request,
                            serial,
                            handle.0,
                            offset,
                            true,
                            Some(initial_budget),
                        )
                        .await,
                    )
                }
                .await;
                match prepared {
                    Ok(Ok(stream)) => {
                        enumerate_plus(reply, reply_cap, stream, identity, mount, &fence).await
                    }
                    Ok(Err(failure)) if failure.rewound() => {
                        reply.error(Errno::EINVAL);
                        RequestDisposition::Complete
                    }
                    Ok(Err(failure)) if failure.stale() => {
                        reply.error(Errno::ESTALE);
                        terminal::directory(&fence, failure).await
                    }
                    Ok(Err(failure)) if failure.fenced() => {
                        reply.error(terminal::STOPPED);
                        terminal::directory(&fence, failure).await
                    }
                    Ok(Err(failure)) => {
                        reply.error(Errno::EIO);
                        failed(request, mount, input, Box::new(failure))
                    }
                    Err(error) => {
                        reply.error(Errno::EIO);
                        failed(request, mount, input, error)
                    }
                }
            }),
        );
    }
    pub(super) fn release_directory(
        &self,
        req: &Request,
        inode: INodeNo,
        handle: FileHandle,
        reply: ReplyEmpty,
    ) {
        let Some((permit, reply)) =
            self.receive_reply(Opcode::Releasedir, 0, reply, ReplyEmpty::error)
        else {
            return;
        };
        let mount = self.queue.identity();
        let services = self.services.clone();
        let fence = self.fence.clone();
        let serial = self.identity.serial(inode);
        let request = req.unique().0;
        self.serve(
            permit,
            Box::pin(async move {
                let outcome = async {
                    let serial =
                        serial.map_err(|error| io::Error::from_raw_os_error(error.code()))?;
                    let services = services.request(&fence)?;
                    // One owner job finds the open descriptor and closes it.
                    // It only gives back, so a stopped mount never refuses it.
                    let started = std::time::Instant::now();
                    let closed = services.close_directory(mount, serial, handle.0).await;
                    crate::request::charge(crate::request::Phase::CloseDirectory, started);
                    drop(closed?);
                    Ok::<_, ServiceError>(())
                }
                .await;
                match outcome {
                    Ok(()) => {
                        reply.ok();
                        RequestDisposition::Complete
                    }
                    Err(error) => {
                        reply.error(Errno::EIO);
                        failed(
                            request,
                            mount,
                            KernelInput::Release {
                                inode: inode.0,
                                handle: handle.0,
                                directory: true,
                            },
                            error,
                        )
                    }
                }
            }),
        );
    }
}
async fn enumerate(
    mut reply: ReplyDirectory,
    reply_cap: usize,
    mut stream: DirectoryStream,
    identity: Identity,
    fence: &Fence,
) -> RequestDisposition {
    let mut reply_bytes = 0;
    for (name, serial, cookie) in stream.dots() {
        let inode = match identity.inode(serial) {
            Ok(inode) => inode,
            Err(error) => {
                reply.error(error);
                return RequestDisposition::Retained(Box::new(
                    stream.retain(Box::new(io::Error::from_raw_os_error(error.code()))),
                ));
            }
        };
        if add(
            &mut reply,
            &mut reply_bytes,
            inode,
            cookie,
            FileType::Directory,
            OsStr::new(name),
        ) {
            reply.ok();
            return RequestDisposition::Complete;
        }
    }
    stream.set_budget(KernelDirectoryBudget {
        bytes: reply_cap.saturating_sub(reply_bytes),
        entry_overhead: DIRENT_HEADER,
        align: 8,
    });
    loop {
        let batch = match stream.next().await {
            // Nothing is held in the engine after the visits: the reply
            // ends the request.
            Ok(DirectoryStep::End(_)) => {
                reply.ok();
                return RequestDisposition::Complete;
            }
            Ok(DirectoryStep::Batch(batch)) => batch,
            Err(error) => {
                reply.error(terminal::errno(error.fenced(), error.stale()));
                return terminal::directory(fence, error).await;
            }
        };
        let mut accepted = 0;
        let mut conversion_error = None;
        for (entry, cookie) in batch.entries() {
            let inode = match identity.inode(entry.serial) {
                Ok(inode) => inode,
                Err(error) => {
                    conversion_error = Some(error);
                    break;
                }
            };
            if add(
                &mut reply,
                &mut reply_bytes,
                inode,
                cookie,
                file_type(entry.kind),
                OsStr::from_bytes(&entry.name),
            ) {
                break;
            }
            accepted += 1;
        }
        if let Some(error) = conversion_error {
            reply.error(error);
            return RequestDisposition::Retained(Box::new(
                batch.retain(Box::new(io::Error::from_raw_os_error(error.code()))),
            ));
        }
        stream = match batch.accept(accepted).await {
            Ok(stream) => stream,
            // A fenced publication published nothing: the offered entries
            // are never sent. Any other failure here is retained.
            Err(error) => {
                reply.error(terminal::errno(error.fenced(), error.stale()));
                return terminal::directory(fence, error).await;
            }
        };
    }
}
async fn enumerate_plus(
    mut reply: ReplyDirectoryPlus,
    reply_cap: usize,
    mut stream: DirectoryStream,
    identity: Identity,
    mount: KernelMount,
    fence: &Fence,
) -> RequestDisposition {
    let mut reply_bytes = 0;
    for (name, serial, cookie) in stream.dots() {
        let inode = match identity.inode(serial) {
            Ok(inode) => inode,
            Err(error) => {
                reply.error(error);
                return RequestDisposition::Retained(Box::new(
                    stream.retain(Box::new(io::Error::from_raw_os_error(error.code()))),
                ));
            }
        };
        // Dots carry their real `d_ino` with `entry_out.nodeid = 0` so the
        // kernel takes no extra lookup reference.
        if add_plus_entry_only(
            &mut reply,
            reply_cap,
            &mut reply_bytes,
            inode,
            cookie,
            FileType::Directory,
            OsStr::new(name),
        ) {
            reply.ok();
            return RequestDisposition::Complete;
        }
    }
    stream.set_budget(KernelDirectoryBudget {
        bytes: reply_cap.saturating_sub(reply_bytes),
        entry_overhead: DIRENTPLUS_HEADER,
        align: 8,
    });
    let generation = Generation(mount.owner_id());
    loop {
        let mut batch = match stream.next().await {
            Ok(DirectoryStep::End(_)) => {
                reply.ok();
                return RequestDisposition::Complete;
            }
            Ok(DirectoryStep::Batch(batch)) => batch,
            Err(error) => {
                reply.error(terminal::errno(error.fenced(), error.stale()));
                return terminal::directory(fence, error).await;
            }
        };
        let handed_out = batch.publishes();
        // A dirty cold window checks only the fitting prefix in a local visit
        // after releasing its Store reader. Reused replies send entry-only
        // dirents (`nodeid = 0`) and need no attribute refresh.
        let prefix = if handed_out && batch.needs_attributes() {
            let mut used = reply_bytes;
            let prefix = batch
                .entries()
                .take_while(|(entry, _)| {
                    let size = (DIRENTPLUS_HEADER + entry.name.len()).next_multiple_of(8);
                    if size > reply_cap - used {
                        return false;
                    }
                    used += size;
                    true
                })
                .count();
            if let Err(error) = batch.refresh_attributes(prefix).await {
                let failure = batch.retain(error);
                reply.error(terminal::errno(failure.fenced(), failure.stale()));
                return terminal::directory(fence, failure).await;
            }
            prefix
        } else {
            usize::MAX
        };
        let mut accepted = 0;
        let mut conversion_error = None;
        for (entry, cookie) in batch.entries().take(prefix) {
            let inode = match identity.inode(entry.serial) {
                Ok(inode) => inode,
                Err(error) => {
                    conversion_error = Some(error);
                    break;
                }
            };
            let name = OsStr::from_bytes(&entry.name);
            let full = match entry.stat.as_ref().filter(|_| handed_out) {
                Some(stat) => {
                    let attr = match identity.attributes(stat) {
                        Ok(attr) => attr,
                        Err(error) => {
                            conversion_error = Some(error);
                            break;
                        }
                    };
                    add_plus_entry(
                        &mut reply,
                        reply_cap,
                        &mut reply_bytes,
                        inode,
                        cookie,
                        name,
                        &attr,
                        generation,
                    )
                }
                // Reused offsets, unverified dirty entries, and over-budget
                // cold subdirectories emit `entry_out.nodeid = 0` with their
                // real `dirent.ino` so no lookup reference is taken and no
                // caller observes `d_ino == 0`.
                None => add_plus_entry_only(
                    &mut reply,
                    reply_cap,
                    &mut reply_bytes,
                    inode,
                    cookie,
                    file_type(entry.kind),
                    name,
                ),
            };
            if full {
                break;
            }
            accepted += 1;
        }
        if let Some(error) = conversion_error {
            reply.error(error);
            return RequestDisposition::Retained(Box::new(
                batch.retain(Box::new(io::Error::from_raw_os_error(error.code()))),
            ));
        }
        if handed_out {
            batch.adopt(accepted);
        }
        stream = match batch.accept(accepted).await {
            Ok(stream) => stream,
            Err(error) => {
                reply.error(terminal::errno(error.fenced(), error.stale()));
                return terminal::directory(fence, error).await;
            }
        };
    }
}
const fn file_type(kind: InodeKind) -> FileType {
    match kind {
        InodeKind::Directory => FileType::Directory,
        InodeKind::RegularFile => FileType::RegularFile,
        InodeKind::Symlink => FileType::Symlink,
    }
}
fn add(
    reply: &mut ReplyDirectory,
    used: &mut usize,
    inode: INodeNo,
    cookie: u64,
    kind: FileType,
    name: &OsStr,
) -> bool {
    // Pinned fuse_dirent has two u64s and two u32s; fuser pads each entry to 8.
    // This bounds our reply even if the kernel offers a larger buffer. It does
    // not limit directory size: the last published cookie resumes the next call.
    let size = (DIRENT_HEADER + name.as_bytes().len()).next_multiple_of(8);
    if size > layerfs_overlay::READ_WINDOW - *used {
        return true;
    }
    if reply.add(inode, cookie, kind, name) {
        return true;
    }
    *used += size;
    false
}
#[allow(clippy::too_many_arguments)]
fn add_plus_entry(
    reply: &mut ReplyDirectoryPlus,
    reply_cap: usize,
    used: &mut usize,
    inode: INodeNo,
    cookie: u64,
    name: &OsStr,
    attr: &FileAttr,
    generation: Generation,
) -> bool {
    let size = (DIRENTPLUS_HEADER + name.as_bytes().len()).next_multiple_of(8);
    if size > reply_cap - *used {
        return true;
    }
    if reply.add(inode, cookie, name, &TTL, attr, generation) {
        return true;
    }
    *used += size;
    false
}
fn add_plus_entry_only(
    reply: &mut ReplyDirectoryPlus,
    reply_cap: usize,
    used: &mut usize,
    inode: INodeNo,
    cookie: u64,
    kind: FileType,
    name: &OsStr,
) -> bool {
    let size = (DIRENTPLUS_HEADER + name.as_bytes().len()).next_multiple_of(8);
    if size > reply_cap - *used {
        return true;
    }
    if reply.add_entry_only(inode, cookie, kind, name) {
        return true;
    }
    *used += size;
    false
}
