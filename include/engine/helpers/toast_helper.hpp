#ifndef LINUXPLORER_ENGINE_TOAST_HELPER_HPP_
#define LINUXPLORER_ENGINE_TOAST_HELPER_HPP_

#include <engine/enginefwd.hpp>

#include <cstdint>
#include <format>
#include <concepts>
#include <expected>
#include <filesystem>
#include <wintoastlib.h>

namespace linuxplorer::engine::helpers {
	class default_toast_handler : public WinToastLib::IWinToastHandler {
	public:
		default_toast_handler() {}

		inline void toastActivated() const override {}
		inline void toastActivated(int actionIndex) const override {}
		inline void toastActivated(std::wstring response) const override {}
		inline void toastDismissed(WinToastLib::IWinToastHandler::WinToastDismissalReason state) const override {}
		inline void toastFailed() const override {}
	};

	enum class toast_images {
		information,
		warning,
		error
	};

	class wintoast_category : public std::error_category {
	public:
		const char* name() const noexcept override {
			return "WinToast error codes";
		}
		std::string message(int ev) const override {
			switch (static_cast<WinToastLib::WinToast::WinToastError>(ev)) {
			case WinToastLib::WinToast::WinToastError::NoError:
				return "No error.";
			case WinToastLib::WinToast::WinToastError::NotInitialized:
				return "The library has not been initialized.";
			case WinToastLib::WinToast::WinToastError::SystemNotSupported:
				return "The OS does not support WinToast.";
			case WinToastLib::WinToast::WinToastError::ShellLinkNotCreated:
				return "The library was not able to create a Shell Link for the app.";
			case WinToastLib::WinToast::WinToastError::InvalidAppUserModelID:
				return "The AUMI is not a valid one.";
			case WinToastLib::WinToast::WinToastError::InvalidParameters:
				return "The parameters used to configure the library are not valid normally because an invalid AUMI or App Name.";
			case WinToastLib::WinToast::WinToastError::InvalidHandler:
				return "The handler is not a valid one.";
			case WinToastLib::WinToast::WinToastError::NotDisplayed:
				return "The toast was created correctly but WinToast was not able to display the toast.";
			default:
				return "Unknown error.";
			}
		}
	};

	class gdiplus_category : public std::error_category {
	public:
		const char* name() const noexcept override {
			return "GDI+ error codes";
		}
		std::string message(int ev) const override {
			return "GDI+ returned an error.";
		}
	};

	namespace internal {
		bool LINUXPLORER_ENGINE_API try_initialize_toast_backend_this_thread();
		std::expected<std::filesystem::path, std::error_code> LINUXPLORER_ENGINE_API try_get_image_asset(toast_images image);
	}

	template <class handler_type = default_toast_handler, class... Args>
	requires std::derived_from<handler_type, WinToastLib::IWinToastHandler>
	std::expected<std::int64_t, std::error_code> try_show_toast(toast_images image, std::wformat_string<Args...> format, Args&&... args) {
		bool has_initialized_this_time = internal::try_initialize_toast_backend_this_thread();

		WinToastLib::WinToastTemplate templ(WinToastLib::WinToastTemplate::ImageAndText04);
		auto asset_path = internal::try_get_image_asset(image);
		if (!asset_path) {
			return std::unexpected(asset_path.error());
		}
		templ.setImagePath(*asset_path);

		auto handler_ptr = new handler_type();
		WinToastLib::WinToast::WinToastError error;

		std::wstring plane = std::format(format, std::forward<Args>(args)...);

		std::size_t start = 0;
		std::size_t end = -1;
		int i = 0;
		do {
			start = end + 1;
			end = plane.find(L'\n', start);
			auto text = plane.substr(start, end - start);
			templ.setTextField(text, static_cast<WinToastLib::WinToastTemplate::TextField>(i));
			if (end != std::wstring::npos) i++;
		} while (end != std::wstring::npos && i < 2);

		if (i >= 2) templ.setTextField(plane.substr(end + 1, std::wstring::npos), WinToastLib::WinToastTemplate::TextField::ThirdLine);
		
		auto toast_id = WinToastLib::WinToast::instance()->showToast(templ, handler_ptr, &error);
		if (toast_id < 0) {
			return std::unexpected(std::error_code(error, wintoast_category()));
		}
		else {
			return toast_id;
		}
	}
}

#endif // LINUXPLORER_ENGINE_TOAST_HELPER_HPP_