#ifndef LINUXPLORER_ENGINE_TOAST_HELPER_HPP_
#define LINUXPLORER_ENGINE_TOAST_HELPER_HPP_

#include <engine/enginefwd.hpp>

#include <filesystem>
#include <cstdint>
#include <format>
#include <concepts>
#include <expected>
#include <thread>

#include <util/charset/multibyte_wide_compat_helper.hpp>

#include <engine/exceptions/error_categories.hpp>
#include <engine/contexts/notification_context.hpp>

#include <quill/std/WideString.h>
#include <quill/Logger.h>
#include <quill/LogMacros.h>

namespace linuxplorer::engine::helpers {
	enum class toast_images {
		information,
		warning,
		error
	};

	enum class logging_level {
		info,
		warning,
		error,
		critical
	};

	namespace internal {
		std::expected<std::filesystem::path, std::error_code> LINUXPLORER_ENGINE_API try_get_image_asset(toast_images image);

		template <class handler_type>
		requires std::derived_from<handler_type, models::notification::notification_handler>
		bool show_toast_impl(toast_images image, const std::wstring& plain) {
			WinToastLib::WinToastTemplate templ(WinToastLib::WinToastTemplate::ImageAndText04);
			auto asset_path = internal::try_get_image_asset(image);
			if (!asset_path) {
				return false;
			}
			templ.setImagePath(*asset_path);

			auto handler_ptr = std::make_unique<handler_type>();
			WinToastLib::WinToast::WinToastError error;

			std::size_t start = 0;
			std::size_t end = -1;
			int i = 0;
			do {
				start = end + 1;
				end = plain.find(L'\n', start);
				auto text = plain.substr(start, end - start);
				templ.setTextField(text, static_cast<WinToastLib::WinToastTemplate::TextField>(i));
				if (end != std::wstring::npos) i++;
			} while (end != std::wstring::npos && i < 2);

			if (i >= 2) templ.setTextField(plain.substr(end + 1, std::wstring::npos), WinToastLib::WinToastTemplate::TextField::ThirdLine);

			models::notification::toast_notification notification(templ, std::move(handler_ptr));
			contexts::notification_context::request_issue(std::move(notification));
			return true;
		}

		template <class handler_type>
		requires std::derived_from<handler_type, models::notification::notification_handler>
		bool log_and_show_toast_impl(logging_level level, quill::Logger* logger, toast_images image, const std::wstring& plain) {
			switch (level) {
			case logging_level::info:
				LOG_INFO(logger, plain);
				break;
			case logging_level::warning:
				LOG_WARNING(logger, plain);
				break;
			case logging_level::error:
				LOG_ERROR(logger, plain);
				break;
			case logging_level::critical:
				LOG_CRITICAL(logger, plain);
				break;
			default:
				break;
			}

			return show_toast_impl<handler_type>(image, plain);
		}
	}

	template <class handler_type = models::notification::notification_handler, class... Args>
	requires std::derived_from<handler_type, models::notification::notification_handler>
	bool show_toast(toast_images image, std::wformat_string<Args...> format, Args&&... args) {
		return internal::show_toast_impl<handler_type>(image, std::format(format, std::forward<Args>(args)...));
	}

	template <class handler_type = models::notification::notification_handler, class... Args>
	requires std::derived_from<handler_type, models::notification::notification_handler>
	bool show_toast(toast_images image, std::format_string<Args...> format, Args&&... args) {
		return internal::show_toast_impl<handler_type>(image, util::charset::multibyte_wide_compat_helper::convert_multibyte_to_wide(std::format(format, std::forward<Args>(args)...)));
	}

	template <class handler_type = models::notification::notification_handler, class... Args>
	requires std::derived_from<handler_type, models::notification::notification_handler>
	bool log_and_show_toast(logging_level level, quill::Logger* logger, toast_images image, std::wformat_string<Args...> format, Args&&... args) {
		std::wstring formatted = std::format(format, std::forward<Args>(args)...);
		return internal::log_and_show_toast_impl<handler_type>(level, logger, image, formatted);
	}

	template <class handler_type = models::notification::notification_handler, class... Args>
	requires std::derived_from<handler_type, models::notification::notification_handler>
	bool log_and_show_toast(logging_level level, quill::Logger* logger, toast_images image, std::format_string<Args...> format, Args&&... args) {
		std::string formatted = std::format(format, std::forward<Args>(args)...);
		return internal::log_and_show_toast_impl<handler_type>(level, logger, image, util::charset::multibyte_wide_compat_helper::convert_multibyte_to_wide(formatted));
	}
}

#endif // LINUXPLORER_ENGINE_TOAST_HELPER_HPP_