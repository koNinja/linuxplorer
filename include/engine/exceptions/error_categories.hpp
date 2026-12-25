#ifndef LINUXPLORER_ENGINE_ERROR_CATEGORIES_HPP_
#define LINUXPLORER_ENGINE_ERROR_CATEGORIES_HPP_

#include <system_error>

#include <wintoastlib.h>

namespace linuxplorer::engine::exceptions {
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
}

#endif // LINUXPLORER_ENGINE_ERROR_CATEGORIES_HPP_