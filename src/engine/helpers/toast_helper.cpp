#include <engine/helpers/toast_helper.hpp>

#include <filesystem>
#include <engine/win32/handle.hpp>
#include <shlobj_core.h>
#include <gdiplus.h>
#include <vector>

#define TO_WSTRING(x)	L#x
#define WSTRINGIFY(x)	TO_WSTRING(x)

namespace linuxplorer::engine::helpers {
	namespace internal {
		static std::expected<std::filesystem::path, std::error_code> try_get_temporary_store() {
			wchar_t path[MAX_PATH];
			auto ret = ::GetEnvironmentVariableW(
				L"Temp",
				path,
				MAX_PATH
			);
			if (!ret) return std::unexpected(std::error_code(::GetLastError(), std::system_category()));
			else return path;
		}

		struct icon_handle_traits {
			using handle_type = ::HICON;
			inline static constexpr handle_type invalid() noexcept {
				return nullptr;
			}
			static inline void close(handle_type handle) noexcept {
				::DestroyIcon(handle);
			}
		};
		using unique_icon_handle = win32::basic_unique_handle<icon_handle_traits>;

		static std::expected<unique_icon_handle, std::error_code> try_extract_icon(const std::filesystem::path& resource_path, std::uint32_t icon_index, std::uint16_t size) {
			std::uint32_t icon_size = MAKELONG(size, 16);

			::HICON hicon;
			::HRESULT hr = ::SHDefExtractIconW(
				resource_path.c_str(),
				icon_index,
				0,
				&hicon,
				nullptr,
				icon_size
			);
			if (FAILED(hr)) {
				return std::unexpected(std::error_code(hr, std::system_category()));
			}

			return hicon;
		}

		static std::expected<void, std::error_code> try_save_as_png(const std::filesystem::path& save_path, const unique_icon_handle& icon) {
			::ICONINFO icon_info{};
			if (!::GetIconInfo(icon.get(), &icon_info)) {
				return std::unexpected(std::error_code(::GetLastError(), std::system_category()));
			}

			struct bitmap_releaser {
				::HBITMAP hbmColor;
				::HBITMAP hbmMask;
				~bitmap_releaser() {
					if (hbmColor) ::DeleteObject(hbmColor);
					if (hbmMask) ::DeleteObject(hbmMask);
				}
			} releaser{ icon_info.hbmColor, icon_info.hbmMask };

			::BITMAP bm{};
			if (::GetObjectW(icon_info.hbmColor, sizeof(bm), &bm) == 0) {
				return std::unexpected(std::error_code(::GetLastError(), std::system_category()));
			}

			const int width = bm.bmWidth;
			const int height = bm.bmHeight;

			::BITMAPINFO bmi{};
			bmi.bmiHeader.biSize = sizeof(::BITMAPINFOHEADER);
			bmi.bmiHeader.biWidth = width;
			bmi.bmiHeader.biHeight = -height;
			bmi.bmiHeader.biPlanes = 1;
			bmi.bmiHeader.biBitCount = 32;
			bmi.bmiHeader.biCompression = BI_RGB;

			HDC hdc = ::GetDC(nullptr);
			std::vector<std::uint32_t> pixels(width * height);
			if (!::GetDIBits(hdc, icon_info.hbmColor, 0, height, pixels.data(), &bmi, DIB_RGB_COLORS)) {
				::ReleaseDC(nullptr, hdc);
				return std::unexpected(std::error_code(::GetLastError(), std::system_category()));
			}

			bool has_alpha = false;
			for (std::uint32_t pixel : pixels) {
				if ((pixel & 0xFF000000) != 0) {
					has_alpha = true;
					break;
				}
			}

			if (!has_alpha && icon_info.hbmMask) {
				std::vector<std::uint32_t> mask_pixels(width * height);
				if (::GetDIBits(hdc, icon_info.hbmMask, 0, height, mask_pixels.data(), &bmi, DIB_RGB_COLORS)) {
					for (size_t i = 0; i < pixels.size(); ++i) {
						if (mask_pixels[i] & 0x00FFFFFF) {
							pixels[i] = 0x00000000; // マスク白領域は透明
						}
						else {
							pixels[i] |= 0xFF000000; // マスク黒領域は不透明
						}
					}
				}
			}
			::ReleaseDC(nullptr, hdc);

			Gdiplus::Bitmap bitmap(width, height, PixelFormat32bppARGB);
			Gdiplus::Rect rect(0, 0, width, height);
			Gdiplus::BitmapData bmp_data;

			Gdiplus::Status status;

			status = bitmap.LockBits(&rect, Gdiplus::ImageLockModeWrite, PixelFormat32bppARGB, &bmp_data);
			if (status!= Gdiplus::Status::Ok) {
				return std::unexpected(std::error_code(status, gdiplus_category()));
			}

			auto dest = static_cast<std::uint32_t*>(bmp_data.Scan0);
			const size_t stride_elements = bmp_data.Stride / sizeof(std::uint32_t);

			for (int y = 0; y < height; ++y) {
				for (int x = 0; x < width; ++x) {
					dest[y * stride_elements + x] = pixels[y * width + x];
				}
			}

			bitmap.UnlockBits(&bmp_data);

			std::uint32_t num = 0, size = 0;
			status = Gdiplus::GetImageEncodersSize(&num, &size);
			if (size == 0) return std::unexpected(std::error_code(status, gdiplus_category()));;

			std::vector<std::byte> bytes_image_codec_info(size);
			auto image_codec_info = reinterpret_cast<Gdiplus::ImageCodecInfo*>(bytes_image_codec_info.data());
			status = Gdiplus::GetImageEncoders(num, size, image_codec_info);
			if (status != Gdiplus::Status::Ok) return std::unexpected(std::error_code(status, gdiplus_category()));

			constexpr const wchar_t* target_mime_type = L"image/png";
			::CLSID png_clsid;
			bool has_clsid_found = false;
			for (std::uint32_t i = 0; i < num; i++) {
				if (::wcscmp(image_codec_info[i].MimeType, target_mime_type) == 0) {
					png_clsid = image_codec_info[i].Clsid;
					has_clsid_found = true;
					break;
				}
			}
			if (!has_clsid_found) {
				return std::unexpected(std::error_code(Gdiplus::Status::UnknownImageFormat, gdiplus_category()));
			}

			status = bitmap.Save(save_path.c_str(), &png_clsid, nullptr);
			if (status != Gdiplus::Status::Ok) return std::unexpected(std::error_code(status, gdiplus_category()));

			return {};
		}

		bool try_initialize_toast_backend_this_thread() {
			if (!WinToastLib::WinToast::isCompatible() || WinToastLib::WinToast::instance()->isInitialized()) return false;

			WinToastLib::WinToast::instance()->setAppName(L"Linuxplorer");
			auto aumi = WinToastLib::WinToast::configureAUMI(
				WSTRINGIFY(LINUXPLORER_VENDOR_NAME),
				WSTRINGIFY(LINUXPLORER_PROJECT_NAME),
				WSTRINGIFY(LINUXPLORER_CLOUD_PROVIDER_NAME),
				WSTRINGIFY(LINUXPLORER_VERSION)
			);
			WinToastLib::WinToast::instance()->setAppUserModelId(aumi);

			return WinToastLib::WinToast::instance()->initialize();
		}

		std::expected<std::filesystem::path, std::error_code> try_get_image_asset(toast_images image) {
			constexpr auto image_path_to_extract = L"C:\\Windows\\system32\\imageres.dll";
			constexpr std::uint16_t icon_size_to_extract = 256;

			auto try_prepare_asset = 
				[image_path_to_extract, icon_size_to_extract](std::uint32_t icon_index_to_extract, std::filesystem::path filename) -> std::expected<std::pair<win32::unique_file_handle, std::filesystem::path>, std::error_code> {
				
				auto temp_path = try_get_temporary_store();
				if (!temp_path) return std::unexpected(temp_path.error());

				auto image_path = *temp_path / L"Linuxplorer" / filename;
				::CreateDirectoryW(image_path.parent_path().c_str(), nullptr);

				auto hicon = try_extract_icon(image_path_to_extract, icon_index_to_extract, icon_size_to_extract);
				if (!hicon) return std::unexpected(hicon.error());

				Gdiplus::GdiplusStartupInput gdiplus_startup_input;
				::ULONG_PTR gdiplus_token;
				Gdiplus::GdiplusStartup(&gdiplus_token, &gdiplus_startup_input, nullptr);
				auto gdiplus_status = try_save_as_png(image_path, *hicon);
				Gdiplus::GdiplusShutdown(gdiplus_token);
				if (!gdiplus_status) return std::unexpected(gdiplus_status.error());

				win32::unique_file_handle result = ::CreateFileW(
					image_path.c_str(),
					GENERIC_READ,
					FILE_SHARE_READ,
					nullptr,
					OPEN_EXISTING,
					FILE_FLAG_DELETE_ON_CLOSE,
					nullptr
				);
				if (!result) return std::unexpected(std::error_code(::GetLastError(), std::system_category()));

				return std::pair(std::move(result), image_path);
			};

			switch (image) {
			case toast_images::information:
			{
				constexpr std::uint32_t icon_index_to_extract = 76;

				static std::pair<win32::unique_file_handle, std::filesystem::path> info_image_file;
				if (!info_image_file.first) {
					auto expc = try_prepare_asset(76, L"info.png");
					if (!expc) return std::unexpected(expc.error());
					info_image_file = std::move(*expc);
				}
				return info_image_file.second;
			}
			case toast_images::warning:
			{
				static std::pair<win32::unique_file_handle, std::filesystem::path> warn_image_file;
				if (!warn_image_file.first) {
					auto expc = try_prepare_asset(79, L"warn.png");
					if (!expc) return std::unexpected(expc.error());
					warn_image_file = std::move(*expc);
				}
				return warn_image_file.second;
			}
			case toast_images::error:
			{
				static std::pair<win32::unique_file_handle, std::filesystem::path> err_image_file;
				if (!err_image_file.first) {
					auto expc = try_prepare_asset(93, L"err.png");
					if (!expc) return std::unexpected(expc.error());
					err_image_file = std::move(*expc);
				}
				return err_image_file.second;
			}
			default:
				return std::unexpected(std::error_code(static_cast<int>(std::errc::invalid_argument), std::generic_category()));
			}
		}
	}
}