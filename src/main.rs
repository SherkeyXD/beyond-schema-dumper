use anyhow::{bail, Context, Result};
use beyond_schema_dumper::reg::LocateOptions;
use beyond_schema_dumper::{
    export_bundle, locate_metadata_registration, write_bundle, write_runtime_bundle, ExportFormat,
    Metadata, PeImage,
};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum, Debug, Default)]
enum CliFormat {
    #[default]
    Json,
    #[value(alias = "msgpack")]
    Messagepack,
}

impl From<CliFormat> for ExportFormat {
    fn from(value: CliFormat) -> Self {
        match value {
            CliFormat::Json => ExportFormat::Json,
            CliFormat::Messagepack => ExportFormat::Messagepack,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "beyond-schema-dumper",
    version,
    about = "Dumps MemoryPack schema of beyond game from global-metadata.dat and GameAssembly.dll",
    disable_help_subcommand = true
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args, Debug)]
struct ExportArgs {
    /// global-metadata.dat path
    #[arg(long)]
    metadata: PathBuf,
    /// Windows GameAssembly.dll path
    #[arg(long)]
    gameassembly: PathBuf,
    /// Output directory
    #[arg(long)]
    out: PathBuf,
    /// Export format: json (default) or messagepack (msgpack, with lz4 compression)
    #[arg(long, value_enum, default_value_t = CliFormat::Json)]
    format: CliFormat,
    /// Optional MetadataRegistration RVA override (hex or decimal, e.g. 0xC6A0F20)
    #[arg(long, value_parser = parse_u64_arg)]
    meta_reg_rva: Option<u64>,
    /// Fail if critical native probes (CodeMap, MemoryPackReader offsets, or unions) are unresolved
    #[arg(long, default_value_t = false)]
    strict: bool,
    /// Write only the self-contained runtime bundle (schema-bundle.<ext>) for direct BydTools consumption
    #[arg(long, default_value_t = false)]
    runtime_only: bool,
    /// Verbose diagnostic output
    #[arg(short, long, default_value_t = false)]
    verbose: bool,
}

#[derive(Subcommand, Debug)]
#[command(disable_help_subcommand = true)]
enum Cmd {
    /// Write schema-bundle, schemas, type_index, union-map, unmanaged, enums, type.cs, README.md
    Export(ExportArgs),
}

fn parse_u64_arg(s: &str) -> std::result::Result<u64, String> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).map_err(|e| format!("invalid hex RVA '{s}': {e}"))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|e| format!("invalid RVA '{s}': {e}"))
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Export(args) => cmd_export(args),
    }
}

fn cmd_export(args: ExportArgs) -> Result<()> {
    let ExportArgs {
        metadata,
        gameassembly,
        out,
        format,
        meta_reg_rva,
        strict,
        runtime_only,
        verbose,
    } = args;
    let format: ExportFormat = format.into();
    let start_time = std::time::Instant::now();
    if !metadata.is_file() {
        bail!("metadata file not found: {}", metadata.display());
    }
    if !gameassembly.is_file() {
        bail!("gameassembly file not found: {}", gameassembly.display());
    }
    if verbose {
        eprintln!("input metadata     : {}", metadata.display());
        eprintln!("input gameassembly : {}", gameassembly.display());
        eprintln!("output directory   : {}", out.display());
        eprintln!("output format      : {:?}", format);
    } else {
        eprintln!("metadata     {}", metadata.display());
        eprintln!("gameassembly {}", gameassembly.display());
    }

    let meta = Metadata::from_path(&metadata)
        .with_context(|| format!("load metadata {}", metadata.display()))?;
    if verbose {
        eprintln!("loaded metadata: {} type definitions", meta.type_defs.len());
    }

    let pe = PeImage::from_path(&gameassembly)
        .with_context(|| format!("load GameAssembly {}", gameassembly.display()))?;
    if verbose {
        eprintln!(
            "loaded PE image: {} sections, image base {:#x}",
            pe.sections.len(),
            pe.image_base
        );
    }

    let located = locate_metadata_registration(
        &pe,
        meta.type_defs.len() as u64,
        &LocateOptions {
            force_scan: meta_reg_rva.is_none(),
            known_rva: meta_reg_rva,
        },
    )?;
    if let Some(note) = &located.note {
        eprintln!("note: {note}");
    }
    eprintln!(
        "located MetadataRegistration at VA {:#x} (source: {})",
        located.reg.va, located.source
    );

    let bundle = export_bundle(&meta, &pe, &located.reg, located.source)
        .context("export schemas and type index")?;
    let diag = &bundle.diagnostics;
    if verbose {
        eprintln!(
            "diagnostics: code_modules={} (missing={}, source={}), reader_offsets=(remaining={:?}, advance={:?}, type_klass={:?}), unions={} (skipped_tags={}), roots=(exact={}, pattern={}, dir={}, basename={}), missing_types={}",
            diag.codegen_modules_loaded,
            diag.codegen_modules_missing,
            diag.codegen_source,
            diag.reader_offsets.remaining,
            diag.reader_offsets.advance,
            diag.reader_offsets.type_klass,
            diag.unions_recovered,
            diag.skipped_union_tags,
            diag.root_exact_paths,
            diag.root_path_patterns,
            diag.root_dir_prefixes,
            diag.root_basenames,
            diag.missing_types,
        );
    }
    for warn in &diag.warnings {
        eprintln!("warning: {warn}");
    }
    for err in &diag.critical_errors {
        eprintln!("error: {err}");
    }
    if strict && !diag.critical_errors.is_empty() {
        bail!(
            "--strict failed due to {} critical diagnostic error(s): {}",
            diag.critical_errors.len(),
            diag.critical_errors.join("; ")
        );
    }
    let files = if runtime_only {
        vec![write_runtime_bundle(&bundle, &out, format).context("write runtime bundle")?]
    } else {
        write_bundle(&bundle, &out, format).context("write output files")?
    };

    println!(
        "wrote {} wrappers ({} files) to {} in {:.2?}",
        bundle.schemas.wrappers.len(),
        files.len(),
        out.display(),
        start_time.elapsed()
    );
    Ok(())
}
