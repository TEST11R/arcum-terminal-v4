#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [mode, config] if mode == "serve" => {
            arcum_control::native_enrollment::serve(std::path::Path::new(config)).await?
        }
        [mode, config, name] if mode == "register-server" => {
            println!(
                "{}",
                arcum_control::native_enrollment::register_server(
                    std::path::Path::new(config),
                    name
                )?
            );
        }
        [mode, config, id, key] if mode == "issue" => {
            let key: [u8; 32] = hex::decode(key)?
                .try_into()
                .map_err(|_| "invalid device key")?;
            let token = arcum_control::native_enrollment::issue(
                std::path::Path::new(config),
                uuid::Uuid::parse_str(id)?,
                key,
                None,
            )?;
            println!("{token}");
        }
        [mode, config, id, key, generation] if mode == "replace" => {
            let key: [u8; 32] = hex::decode(key)?
                .try_into()
                .map_err(|_| "invalid device key")?;
            let token = arcum_control::native_enrollment::issue(
                std::path::Path::new(config),
                uuid::Uuid::parse_str(id)?,
                key,
                Some(generation.parse()?),
            )?;
            println!("{token}");
        }
        _ => {
            return Err(
                "usage: native-enroll serve CONFIG | issue CONFIG RESOURCE PUBLIC_KEY".into(),
            )
        }
    }
    Ok(())
}
