"""Stage the reviewed Windows build inputs outside a Cloud Files sync root."""

import argparse
import ctypes
import json
import os
import re
import sys
from contextlib import ExitStack, contextmanager
from ctypes import wintypes as win
from hashlib import sha256
from pathlib import Path, PurePosixPath
from tempfile import mkdtemp


SOURCE_DIRS = (
    "gui", "gui/pages", "investigation", "storage", "response", "telemetry", "telemetry/adapters",
)
BUILD_EXTRAS = {"desktop_app.py", "release/windows/Build-AISOC.ps1", "release/windows/requirements.txt"}
VERIFY_EXTRAS = {
    "release/windows/Verify-AISOC.ps1", "s8/__init__.py", "s8/demo.py",
    "tests/__init__.py", "tests/_s7_fixtures.py", "soc_pipeline.py",
    "detection/correlation_engine.py", "detection/pipeline.py", "memory/case_correlation.py",
    "memory/case_search.py", "memory/investigation_memory.py", "memory/s2_investigation.py",
}
MANIFEST = "release/windows/local-source-files.json"
FILE_READ_ATTRIBUTES = 0x80
GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x01
FILE_SHARE_WRITE = 0x02
OPEN_EXISTING = 3
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_DEVICE = 0x40
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
FILE_ATTRIBUTE_OFFLINE = 0x1000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x400000
FILE_STANDARD_INFO_CLASS = 1
FILE_ATTRIBUTE_TAG_INFO_CLASS = 9
FILE_TYPE_DISK = 1
CF_SYNC_ROOT_INFO_PROVIDER = 2
CF_PLACEHOLDER_STATE_PLACEHOLDER = 0x01
CF_PLACEHOLDER_STATE_PARTIAL = 0x10
CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK = 0x20
MAX_INPUT_BYTES = 4 * 1024 * 1024
CLOUD_TAGS = {0x9000001A | (index << 12) for index in range(16)}


class AttributeTagInfo(ctypes.Structure):
    _fields_ = [("attributes", win.DWORD), ("tag", win.DWORD)]


class StandardInfo(ctypes.Structure):
    _fields_ = [("allocation_size", ctypes.c_int64), ("size", ctypes.c_int64),
                ("links", win.DWORD), ("delete_pending", win.BOOLEAN), ("directory", win.BOOLEAN)]


class ProviderInfo(ctypes.Structure):
    _fields_ = [("status", win.DWORD), ("name", win.WCHAR * 256), ("version", win.WCHAR * 256)]


class WindowsFiles:
    def __init__(self):
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        cloud = ctypes.WinDLL("CldApi", winmode=0x800)
        self.create = kernel.CreateFileW
        self.create.argtypes = (win.LPCWSTR, win.DWORD, win.DWORD, win.LPVOID,
                                win.DWORD, win.DWORD, win.HANDLE)
        self.create.restype = win.HANDLE
        self.close = kernel.CloseHandle
        self.close.argtypes = (win.HANDLE,)
        self.close.restype = win.BOOL
        self.info = kernel.GetFileInformationByHandleEx
        self.info.argtypes = (win.HANDLE, ctypes.c_int, win.LPVOID, win.DWORD)
        self.info.restype = win.BOOL
        self.final_name = kernel.GetFinalPathNameByHandleW
        self.final_name.argtypes = (win.HANDLE, win.LPWSTR, win.DWORD, win.DWORD)
        self.final_name.restype = win.DWORD
        self.file_type = kernel.GetFileType
        self.file_type.argtypes = (win.HANDLE,)
        self.file_type.restype = win.DWORD
        self.read = kernel.ReadFile
        self.read.argtypes = (win.HANDLE, win.LPVOID, win.DWORD, ctypes.POINTER(win.DWORD), win.LPVOID)
        self.read.restype = win.BOOL
        self.drive_type = kernel.GetDriveTypeW
        self.drive_type.argtypes = (win.LPCWSTR,)
        self.drive_type.restype = win.UINT
        self.placeholder_state = cloud.CfGetPlaceholderStateFromAttributeTag
        self.placeholder_state.argtypes = (win.DWORD, win.DWORD)
        self.placeholder_state.restype = win.DWORD
        self.provider_info = cloud.CfGetSyncRootInfoByHandle
        self.provider_info.argtypes = (win.HANDLE, ctypes.c_int, win.LPVOID, win.DWORD,
                                      ctypes.POINTER(win.DWORD))
        self.provider_info.restype = ctypes.c_long

    @contextmanager
    def open(self, path, read_content=False):
        access = GENERIC_READ if read_content else FILE_READ_ATTRIBUTES
        # Omit delete sharing so directory names stay anchored during inspection and copying.
        share = FILE_SHARE_READ if read_content else FILE_SHARE_READ | FILE_SHARE_WRITE
        flags = FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS
        handle = self.create(str(path), access, share, None, OPEN_EXISTING, flags, None)
        if handle == ctypes.c_void_p(-1).value:
            raise OSError(f"{path}: {ctypes.WinError(ctypes.get_last_error())}")
        try:
            yield handle
        finally:
            self.close(handle)

    def query(self, handle, info_class, info):
        if not self.info(handle, info_class, ctypes.byref(info), ctypes.sizeof(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        return info

    def describe(self, handle):
        info = self.query(handle, FILE_ATTRIBUTE_TAG_INFO_CLASS, AttributeTagInfo())
        kind = tag_kind(info.attributes, info.tag)
        result = {"kind": kind, "tag": f"0x{info.tag:08X}", "attributes": f"0x{info.attributes:08X}"}
        if kind == "cloud-files":
            state = self.placeholder_state(info.attributes, info.tag)
            provider = ProviderInfo()
            status = self.provider_info(handle, CF_SYNC_ROOT_INFO_PROVIDER, ctypes.byref(provider),
                                        ctypes.sizeof(provider), None)
            result.update(placeholder_state=f"0x{state:08X}", provider=provider.name if status == 0 else None,
                          provider_hresult=f"0x{status & 0xFFFFFFFF:08X}")
        return info, result

    def validate(self, handle, path, info, cloud_root, directory):
        kind = tag_kind(info.attributes, info.tag)
        cloud_allowed = cloud_root is not None and path.is_relative_to(cloud_root)
        if kind != "ordinary" and (kind != "cloud-files" or not cloud_allowed):
            raise ValueError(f"Disallowed reparse tag 0x{info.tag:08X} at {path} ({kind})")
        if bool(info.attributes & FILE_ATTRIBUTE_DIRECTORY) != directory or info.attributes & FILE_ATTRIBUTE_DEVICE:
            raise ValueError(f"Unexpected file type at {path}")
        if self.file_type(handle) != FILE_TYPE_DISK:
            raise ValueError(f"Expected a disk file or directory at {path}")
        if info.attributes & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS):
            raise ValueError(f"Item is not fully available locally: {path}")
        if kind == "cloud-files":
            state = self.placeholder_state(info.attributes, info.tag)
            partial = CF_PLACEHOLDER_STATE_PARTIAL | CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK
            if not state & CF_PLACEHOLDER_STATE_PLACEHOLDER or state & partial:
                raise ValueError(f"Cloud item is not fully available locally at {path} (state 0x{state:08X})")
        name = ctypes.create_unicode_buffer(32768)
        length = self.final_name(handle, name, len(name), 0)
        if not length:
            raise ctypes.WinError(ctypes.get_last_error())
        if length >= len(name) or not name.value.startswith("\\\\?\\") or Path(name.value[4:]) != path:
            raise ValueError(f"Opened path does not match reviewed path: {path} ({name.value})")

    def read_file(self, path, cloud_root):
        # Use the very same no-follow handle for inspection and content.
        with self.open(path, read_content=True) as handle:
            info = self.query(handle, FILE_ATTRIBUTE_TAG_INFO_CLASS, AttributeTagInfo())
            self.validate(handle, path, info, cloud_root, directory=False)
            standard = self.query(handle, FILE_STANDARD_INFO_CLASS, StandardInfo())
            if standard.links != 1 or standard.delete_pending or not 0 <= standard.size <= MAX_INPUT_BYTES:
                raise ValueError(f"Unexpected size or link count: {path}")
            if not standard.size:
                return b""
            data = ctypes.create_string_buffer(standard.size)
            read = win.DWORD()
            if not self.read(handle, data, len(data), ctypes.byref(read), None):
                raise OSError(f"{path}: {ctypes.WinError(ctypes.get_last_error())}")
            if read.value != standard.size:
                raise OSError(f"Incomplete read of {path}")
            return data.raw


def tag_kind(attributes, tag):
    if not attributes & FILE_ATTRIBUTE_REPARSE_POINT:
        return "ordinary" if tag == 0 else "inconsistent"
    if tag in CLOUD_TAGS:
        return "cloud-files"
    return {0xA000000C: "symbolic-link", 0xA0000003: "junction-or-mount-point",
            0x80000021: "legacy-onedrive-tag"}.get(tag, "other-reparse-point")


def drive_path(value):
    path = Path(value)
    if not re.fullmatch(r"[A-Za-z]:\\", path.anchor) or ".." in path.parts:
        raise ValueError(f"Expected an absolute local drive path without '..': {value}")
    return path


def guard_directories(api, stack, held, path, cloud_root):
    for parent in (*reversed(path.parents), path):
        if parent not in held:
            handle = stack.enter_context(api.open(parent))
            info = api.query(handle, FILE_ATTRIBUTE_TAG_INFO_CLASS, AttributeTagInfo())
            api.validate(handle, parent, info, cloud_root, directory=True)
            held.add(parent)


def inspect(api, repo, cloud_root):
    failed = False
    for target in (cloud_root, repo, *(repo / name for name in SOURCE_DIRS)):
        try:
            with ExitStack() as stack:
                guard_directories(api, stack, set(), target.parent, cloud_root)
                handle = stack.enter_context(api.open(target))
                info, description = api.describe(handle)
                try:
                    api.validate(handle, target, info, cloud_root, directory=True)
                    description["status"] = "eligible"
                except (OSError, ValueError) as error:
                    description.update(status="blocked", detail=str(error))
                    failed = True
        except (OSError, ValueError) as error:
            description = {"status": "blocked-before-target", "detail": str(error)}
            failed = True
        print(json.dumps({"path": str(target), **description}), flush=True)
    return 1 if failed else 0


def source_manifest(content):
    groups = json.loads(content.decode("utf-8"))
    if set(groups) != {"build", "verify"}:
        raise ValueError("Unexpected source manifest groups")
    module = r"[a-zA-Z_][a-zA-Z_0-9]*\.py"
    for group, entries in groups.items():
        extras = BUILD_EXTRAS if group == "build" else VERIFY_EXTRAS
        if not extras <= entries.keys():
            raise ValueError(f"Missing explicit {group} files")
        for name, digest in entries.items():
            path = PurePosixPath(name)
            allowed_module = str(path.parent) in SOURCE_DIRS and re.fullmatch(module, path.name)
            if (name != path.as_posix() or (name not in extras and not allowed_module)
                    or not re.fullmatch(r"[a-f0-9]{64}", digest)):
                raise ValueError(f"Invalid {group} manifest entry: {name}")
    return groups


def stage(api, repo, cloud_root, local, group):
    if local.is_relative_to(cloud_root) or api.drive_type(local.anchor) != 3:
        raise ValueError("LOCALAPPDATA must be on a local fixed drive outside OneDrive")
    with ExitStack() as source_stack, ExitStack() as local_stack:
        source_dirs, local_dirs = set(), set()
        guard_directories(api, source_stack, source_dirs, (repo / MANIFEST).parent, cloud_root)
        entries = source_manifest(api.read_file(repo / MANIFEST, cloud_root))[group]
        inputs = {}
        for name, digest in entries.items():
            source = repo / name
            guard_directories(api, source_stack, source_dirs, source.parent, cloud_root)
            inputs[name] = api.read_file(source, cloud_root)
            if sha256(inputs[name]).hexdigest() != digest:
                raise ValueError(f"Source SHA-256 does not match reviewed inventory: {name}")

        guard_directories(api, local_stack, local_dirs, local, None)
        batch = Path(mkdtemp(prefix=f"AISOC-{group}-", dir=local))
        guard_directories(api, local_stack, local_dirs, batch, None)
        destination = batch / "source"
        inventory_path = batch / "source-sha256.json"
        inventory = []
        for name, digest in entries.items():
            path = destination / name
            for parent in (*reversed(path.parent.parents), path.parent):
                if parent not in local_dirs:
                    parent.mkdir()
                    guard_directories(api, local_stack, local_dirs, parent, None)
            with path.open("xb") as file:
                file.write(inputs[name])
            copy_digest = sha256(api.read_file(path, cloud_root=None)).hexdigest()
            if copy_digest != digest:
                raise ValueError(f"Local copy SHA-256 mismatch: {name}")
            inventory.append({"path": name, "source_sha256": digest, "copy_sha256": copy_digest})
        with inventory_path.open("x", encoding="utf-8") as file:
            json.dump(inventory, file, indent=2)
            file.write("\n")
    print(json.dumps({"source_directory": str(destination), "output_directory": str(batch / "output"),
                      "inventory": str(inventory_path)}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("inspect", "prepare"))
    parser.add_argument("--repo", required=True)
    parser.add_argument("--onedrive", required=True)
    parser.add_argument("--group", choices=("build", "verify"), default="build")
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.exit(2, "Native Windows is required.\n")
    try:
        repo, cloud_root = drive_path(args.repo), drive_path(args.onedrive)
        if repo == cloud_root or not repo.is_relative_to(cloud_root):
            raise ValueError("The repository must be under the specified OneDrive root")
        api = WindowsFiles()
        if args.mode == "inspect":
            return inspect(api, repo, cloud_root)
        stage(api, repo, cloud_root, drive_path(os.environ["LOCALAPPDATA"]), args.group)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Source preparation blocked: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
