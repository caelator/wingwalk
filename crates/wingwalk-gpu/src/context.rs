#![forbid(unsafe_code)]

use crate::error::{GpuError, Result};
use std::sync::Arc;

/// Shared `wgpu` device & queue context reusable across headless rendering, video readback, and
/// live viewport compositing (eliminating duplicate GPU devices per subsystem).
#[derive(Clone)]
pub struct GpuContext {
    device: Arc<wgpu::Device>,
    queue: Arc<wgpu::Queue>,
    adapter_info: Option<wgpu::AdapterInfo>,
}

impl GpuContext {
    /// Wraps an already-initialized `wgpu` device & queue (e.g. from `eframe::CreationContext`).
    #[must_use]
    pub fn from_shared(
        device: Arc<wgpu::Device>,
        queue: Arc<wgpu::Queue>,
        adapter_info: Option<wgpu::AdapterInfo>,
    ) -> Self {
        Self {
            device,
            queue,
            adapter_info,
        }
    }

    /// Creates a headless GPU context synchronously using `pollster`.
    pub fn new_headless(power_preference: wgpu::PowerPreference) -> Result<Self> {
        pollster::block_on(Self::new_headless_async(power_preference, false))
    }

    /// Creates a headless GPU context asynchronously.
    pub async fn new_headless_async(
        power_preference: wgpu::PowerPreference,
        force_fallback_adapter: bool,
    ) -> Result<Self> {
        let instance = wgpu::Instance::default();
        let adapter = instance
            .request_adapter(&wgpu::RequestAdapterOptions {
                power_preference,
                compatible_surface: None,
                force_fallback_adapter,
            })
            .await
            .ok_or(GpuError::NoAdapter)?;

        let info = adapter.get_info();
        let (device, queue) = adapter
            .request_device(&wgpu::DeviceDescriptor::default(), None)
            .await
            .map_err(|e| GpuError::DeviceRequest(e.to_string()))?;

        device.on_uncaptured_error(Box::new(|err| {
            eprintln!("wingwalk-gpu uncaptured wgpu error: {err}");
        }));
        device.set_device_lost_callback(|reason, msg| {
            eprintln!("wingwalk-gpu device lost ({reason:?}): {msg}");
        });

        Ok(Self {
            device: Arc::new(device),
            queue: Arc::new(queue),
            adapter_info: Some(info),
        })
    }

    #[must_use]
    pub fn device(&self) -> &wgpu::Device {
        &self.device
    }

    #[must_use]
    pub fn queue(&self) -> &wgpu::Queue {
        &self.queue
    }

    #[must_use]
    pub fn adapter_info(&self) -> Option<&wgpu::AdapterInfo> {
        self.adapter_info.as_ref()
    }

    /// Validates and compiles a WGSL shader module using `wgpu`'s internal `naga` front-end with a
    /// scoped validation error catcher (never panics on invalid WGSL).
    pub fn compile_wgsl(&self, label: &str, wgsl_source: &str) -> Result<wgpu::ShaderModule> {
        self.device.push_error_scope(wgpu::ErrorFilter::Validation);
        let module = self
            .device
            .create_shader_module(wgpu::ShaderModuleDescriptor {
                label: Some(label),
                source: wgpu::ShaderSource::Wgsl(wgsl_source.into()),
            });
        if let Some(err) = pollster::block_on(self.device.pop_error_scope()) {
            return Err(GpuError::ShaderValidation(err.to_string()));
        }
        Ok(module)
    }
}
