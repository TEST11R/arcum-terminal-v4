//! Lab-only package and service files. These do not call dpkg, systemd, or a container daemon.

use std::fs;
use std::path::Path;

use crate::EnrollError;

pub fn set_lab_unit(root: &Path, name: &str, running: bool) -> Result<(), EnrollError> {
    check_name(name)?;
    let dir = root.join("units");
    fs::create_dir_all(&dir).map_err(|_| EnrollError::Exec("unit"))?;
    let path = dir.join(name);
    let body = if running { "running\n" } else { "stopped\n" };
    fs::write(path, body).map_err(|_| EnrollError::Exec("unit"))
}

pub fn lab_unit_running(root: &Path, name: &str) -> Result<bool, EnrollError> {
    check_name(name)?;
    let text =
        fs::read_to_string(root.join("units").join(name)).map_err(|_| EnrollError::Exec("unit"))?;
    Ok(text == "running\n")
}

pub fn set_lab_package(root: &Path, name: &str, installed: bool) -> Result<(), EnrollError> {
    check_name(name)?;
    let dir = root.join("packages");
    fs::create_dir_all(&dir).map_err(|_| EnrollError::Exec("package"))?;
    let path = dir.join(name);
    if installed {
        fs::write(path, "installed\n").map_err(|_| EnrollError::Exec("package"))?;
    } else if path.exists() {
        fs::remove_file(path).map_err(|_| EnrollError::Exec("package"))?;
    }
    Ok(())
}

pub fn lab_package_installed(root: &Path, name: &str) -> Result<bool, EnrollError> {
    check_name(name)?;
    Ok(root.join("packages").join(name).is_file())
}

pub fn set_lab_container(root: &Path, name: &str, running: bool) -> Result<(), EnrollError> {
    check_name(name)?;
    let marker =
        fs::read_to_string(root.join("runtime")).map_err(|_| EnrollError::Exec("container"))?;
    if marker != "lab\n" {
        return Err(EnrollError::Exec("container"));
    }
    let dir = root.join("containers");
    fs::create_dir_all(&dir).map_err(|_| EnrollError::Exec("container"))?;
    let body = if running { "running\n" } else { "stopped\n" };
    fs::write(dir.join(name), body).map_err(|_| EnrollError::Exec("container"))
}

fn check_name(name: &str) -> Result<(), EnrollError> {
    if (1..=64).contains(&name.len())
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
    {
        Ok(())
    } else {
        Err(EnrollError::Exec("name"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lab_units_and_packages_change_only_their_directory() {
        let root = std::env::temp_dir().join(format!("arcum-lab-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        set_lab_unit(&root, "sshd", true).unwrap();
        assert!(lab_unit_running(&root, "sshd").unwrap());
        set_lab_unit(&root, "sshd", false).unwrap();
        assert!(!lab_unit_running(&root, "sshd").unwrap());
        assert!(set_lab_unit(&root, "../sshd", true).is_err());
        set_lab_package(&root, "curl", true).unwrap();
        assert!(lab_package_installed(&root, "curl").unwrap());
        set_lab_package(&root, "curl", false).unwrap();
        assert!(!lab_package_installed(&root, "curl").unwrap());
        assert!(set_lab_container(&root, "web", true).is_err());
        fs::write(root.join("runtime"), "lab\n").unwrap();
        set_lab_container(&root, "web", true).unwrap();
        assert_eq!(
            fs::read_to_string(root.join("containers").join("web")).unwrap(),
            "running\n"
        );
        let _ = fs::remove_dir_all(root);
    }
}
