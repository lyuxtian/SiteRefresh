"""
站点自动更新插件。

在站点自动签到插件判定自动登录失败（Cookie 已失效）时，使用用户名和密码
模拟登录站点，并写回新的 Cookie 与 User-Agent。插件可独立配置 FlareSolverr
地址：站点出现 Cloudflare 人机验证时自动调用该地址完成验证后重试登录，
不读取 MoviePilot 系统设置中的浏览器仿真类型或 FlareSolverr 地址。
"""

import time
from typing import Any, Dict, List, NamedTuple, Optional, Tuple
from urllib.parse import urljoin, urlparse

from lxml import etree

from app.adapters.external.ocr import OcrHelper
from app.application.security.cookie import CookieHelper
from app.application.security.twofactor import TwoFactorAuth
from app.db.site_oper import SiteOper
from app.plugins import _PluginBase
from app.schemas.types import EventType, NotificationType
from app.sdk.browser import launch_browser_context
from app.sdk.config import settings
from app.sdk.events import eventmanager
from app.sdk.logging import logger
from app.sdk.network import RequestUtils, SiteUtils

# 人机验证页面标题特征
_CHALLENGE_TITLE_HINTS = (
    "just a moment",
    "attention required",
    "checking your browser",
    "verifying you are human",
    "one more step",
    "ddos-guard",
    "请稍候",
    "人机验证",
    "安全验证",
)

# 人机验证页面正文特征，避免用过于宽泛的 cloudflare 字样误判正常页面
_CHALLENGE_BODY_MARKERS = (
    "cf_chl_opt",
    "cf-chl-",
    "challenge-platform/h/",
    "orchestrate/chl_page",
    "cf-browser-verification",
    "cf-error-details",
    "attention required! | cloudflare",
    "verifying you are human",
    "enable javascript and cookies to continue",
    "checking your browser before accessing",
    "cf-turnstile",
    "challenges.cloudflare.com",
)

# 挑战页地址特征
_CHALLENGE_URL_MARKERS = (
    "/cdn-cgi/challenge-platform",
    "__cf_chl",
    "challenge-platform",
)

# 站点不可用提示特征
_SITE_UNAVAILABLE_MARKERS = (
    "404 not found",
    "502 bad gateway",
    "503 service unavailable",
    "site not found",
    "没有找到站点",
    "站点不存在",
    "域名未绑定",
    "无法连接到站点",
)


class _LoginResult(NamedTuple):
    """保存一次浏览器登录尝试的结果或待处理的挑战页地址。"""

    cookie: Optional[str] = None
    ua: Optional[str] = None
    message: str = ""
    challenge_url: Optional[str] = None


class SiteRefresh(_PluginBase):
    """站点自动更新插件。"""

    # 插件名称
    plugin_name = "站点自动更新"
    # 插件描述
    plugin_desc = "站点自动签到自动登录失败时，模拟登录更新站点 Cookie 和 UA，可选 FlareSolverr 处理 Cloudflare 人机验证。"
    # 插件图标
    plugin_icon = "Chrome_A.png"
    # 插件版本
    plugin_version = "1.3.0"
    # 插件作者
    plugin_author = "thsrite"
    # 作者主页
    author_url = "https://github.com/thsrite"
    # 插件配置项ID前缀
    plugin_config_prefix = "siterefresh_"
    # 加载顺序
    plugin_order = 2
    # 可使用的用户级别
    auth_level = 2
    # 插件标签
    plugin_label = "站点"

    # 配置属性
    _enabled: bool = False
    _notify: bool = False
    # 格式：站点domain|用户名|用户密码|二次验证秘钥（最后一项可选）
    _siteconf: List[str] = []
    # 插件独立的 FlareSolverr 地址
    _flaresolverr_url: str = ""

    def init_plugin(self, config: dict = None) -> None:
        """根据插件配置初始化运行状态。"""
        self._enabled = False
        self._notify = False
        self._siteconf = []
        self._flaresolverr_url = ""
        if not config:
            return
        self._enabled = bool(config.get("enabled"))
        self._notify = bool(config.get("notify"))
        self._siteconf = [
            line.strip()
            for line in str(config.get("siteconf") or "").splitlines()
            if line.strip()
        ]
        self._flaresolverr_url = str(config.get("flaresolverr_url") or "").strip()

    def get_state(self) -> bool:
        """返回插件是否已启用。"""
        return self._enabled

    @eventmanager.register(EventType.PluginAction)
    def site_refresh(self, event: Any) -> None:
        """响应站点自动签到失败事件，模拟登录并更新站点 Cookie 和 UA。"""
        if not self.get_state() or not event:
            return
        event_data = event.event_data or {}
        if event_data.get("action") != "site_refresh":
            return
        site_id = event_data.get("site_id")
        if not site_id:
            logger.error("未获取到site_id")
            return

        site = SiteOper().get(site_id)
        if not site:
            logger.error(f"未获取到site_id {site_id} 对应的站点数据")
            return

        site_name = site.name
        site_config = self._find_site_config(site.url)
        if not site_config:
            logger.error(f"未获取到站点{site_name}配置，已跳过")
            return
        siteuser, sitepwd, sitecode = site_config

        logger.info(f"开始尝试登录站点 {site_name}")
        state, message = self._refresh_site_cookie(
            site=site,
            username=siteuser,
            password=sitepwd,
            two_step_code=sitecode,
        )
        if state:
            logger.info(f"站点{site_name}自动更新Cookie和Ua成功")
        else:
            logger.error(f"站点{site_name}自动更新Cookie和Ua失败：{message}")

        if self._notify:
            text = "自动更新Cookie和Ua成功" if state else f"自动更新Cookie和Ua失败：{message}"
            self.post_message(
                mtype=NotificationType.SiteMessage,
                title=f"站点 {site_name} Cookie已失效。",
                text=text,
            )

    @staticmethod
    def _extract_domain(value: str) -> str:
        """从 URL 或域名配置中提取主机名。"""
        text = str(value or "").strip().lower()
        if not text:
            return ""
        if "://" in text:
            host = urlparse(text).hostname or ""
        else:
            host = text.split("/", 1)[0].split(":", 1)[0]
        return host.lower().strip(".")

    def _find_site_config(self, site_url: str) -> Optional[Tuple[str, str, str]]:
        """按站点域名查找配置的用户名、密码和二次验证秘钥。"""
        site_domain = self._extract_domain(site_url)
        for site_conf in self._siteconf:
            parts = str(site_conf).split("|")
            try:
                siteurl, siteuser, sitepwd, *sitecode = parts
                sitecode_value = str(sitecode[0]).strip() if sitecode else ""
            except Exception as error:
                logger.error(f"{site_conf}配置有误:{error}，已跳过")
                continue
            siteurl = str(siteurl).strip()
            siteuser = str(siteuser).strip()
            sitepwd = str(sitepwd).strip()
            if not siteurl or not siteuser or not sitepwd:
                logger.error(f"{site_conf}配置不完整，已跳过")
                continue
            cfg_domain = self._extract_domain(siteurl)
            if cfg_domain and (
                site_domain == cfg_domain
                or site_domain.endswith(f".{cfg_domain}")
                or cfg_domain in site_domain
            ):
                return siteuser, sitepwd, sitecode_value
        return None

    def _refresh_site_cookie(
        self,
        site: Any,
        username: str,
        password: str,
        two_step_code: str = "",
    ) -> Tuple[bool, str]:
        """执行站点模拟登录，成功后写回站点 Cookie 和 UA。"""
        url = str(getattr(site, "url", "") or "").strip()
        if not url:
            return False, "站点地址为空"
        timeout = int(getattr(site, "timeout", None) or 60)
        proxy_url = self._resolve_proxy_url(site)
        fs_address = self._flaresolverr_url.strip()
        fs_cookies: List[dict] = []
        fs_ua: Optional[str] = None
        solved_urls: set = set()
        last_message = "登录失败"

        for _attempt in range(3):
            result = self._browser_login(
                url=url,
                username=username,
                password=password,
                two_step_code=two_step_code,
                timeout=timeout,
                proxy_url=proxy_url,
                init_cookies=fs_cookies or None,
                init_ua=fs_ua,
            )
            if result.cookie:
                payload: Dict[str, Any] = {"cookie": result.cookie}
                if result.ua:
                    payload["ua"] = result.ua
                updated = SiteOper().update(site.id, payload)
                if not updated:
                    return False, "站点已删除，Cookie未保存"
                return True, ""

            last_message = result.message or "登录失败"
            if not result.challenge_url:
                return False, last_message
            if not fs_address:
                return False, f"{last_message}（未配置 FlareSolverr 地址，无法自动通过人机验证）"

            challenge_key = result.challenge_url.split("#", 1)[0]
            if challenge_key in solved_urls:
                return False, f"{last_message}（FlareSolverr 已尝试，仍被拦截）"
            solved_urls.add(challenge_key)

            logger.info(
                f"站点 {getattr(site, 'name', '')} 检测到 Cloudflare/人机验证，"
                "使用插件配置的 FlareSolverr 处理"
            )
            solution = self._flaresolverr_get(
                address=fs_address,
                url=result.challenge_url,
                timeout=timeout,
                proxy_url=proxy_url,
            )
            if not solution:
                return False, f"{last_message}（FlareSolverr 调用失败）"
            cookies = solution.get("cookies") or []
            user_agent = solution.get("userAgent")
            if not cookies and not user_agent:
                return False, f"{last_message}（FlareSolverr 未返回有效 Cookie 或 UA）"
            fs_cookies = self._merge_cookies(fs_cookies, cookies)
            if user_agent:
                fs_ua = str(user_agent)

        return False, last_message

    @staticmethod
    def _resolve_proxy_url(site: Any) -> Optional[str]:
        """按站点代理开关解析 MoviePilot 已配置的浏览器代理地址。"""
        if not getattr(site, "proxy", False):
            return None
        raw_proxy = getattr(settings, "PROXY", None)
        if isinstance(raw_proxy, dict):
            value = raw_proxy.get("http") or raw_proxy.get("https")
            if value:
                return str(value)
        elif isinstance(raw_proxy, str) and raw_proxy.strip():
            return raw_proxy.strip()
        raw_server = getattr(settings, "PROXY_SERVER", None)
        if isinstance(raw_server, dict):
            value = raw_server.get("server")
            if value:
                return str(value)
        elif isinstance(raw_server, str) and raw_server.strip():
            return raw_server.strip()
        return None

    def _browser_login(
        self,
        *,
        url: str,
        username: str,
        password: str,
        two_step_code: str,
        timeout: int,
        proxy_url: Optional[str],
        init_cookies: Optional[List[dict]] = None,
        init_ua: Optional[str] = None,
    ) -> _LoginResult:
        """在独立浏览器上下文中执行站点登录，返回 Cookie、UA 或挑战页地址。"""
        context = None
        page = None
        try:
            launch_kwargs: Dict[str, Any] = {"headless": True}
            if proxy_url:
                launch_kwargs["proxy"] = {"server": proxy_url}
            if init_ua:
                launch_kwargs["user_agent"] = init_ua
            context = launch_browser_context(**launch_kwargs)
            cookies_added = False
            if init_cookies:
                cookies_added = self._add_context_cookies(context, init_cookies, url)
            page = context.new_page()
            if init_cookies and not cookies_added:
                cookie_header = self._cookie_header(init_cookies)
                if cookie_header:
                    page.set_extra_http_headers({"cookie": cookie_header})

            page.goto(url, wait_until="domcontentloaded", timeout=timeout * 1000)
            self._wait_page_loaded(page, timeout)
            page_url = getattr(page, "url", "") or url
            html_text = CookieHelper.get_page_content(page)
            if not html_text:
                return _LoginResult(message="获取源码失败")
            challenge_url = self._challenge_url(html_text, page_url)
            if challenge_url:
                return _LoginResult(message="站点需要完成 Cloudflare/人机验证", challenge_url=challenge_url)
            issue = self._page_issue(html_text, page_url)
            if issue:
                return _LoginResult(message=issue)

            html = etree.HTML(html_text)
            if html is None:
                return _LoginResult(message="解析网页源码失败")
            username_xpath, password_xpath = CookieHelper._find_login_fields(html)

            if not username_xpath or not password_xpath:
                login_url = CookieHelper._find_login_page_url(html, page_url)
                if login_url and login_url.rstrip("/") != page_url.rstrip("/"):
                    try:
                        page.goto(login_url, wait_until="domcontentloaded", timeout=timeout * 1000)
                        self._wait_page_loaded(page, timeout)
                    except Exception as error:
                        return _LoginResult(message=f"打开登录页面失败：{str(error)}")
                    page_url = getattr(page, "url", "") or login_url
                    html_text = CookieHelper.get_page_content(page)
                    challenge_url = self._challenge_url(html_text or "", page_url)
                    if challenge_url:
                        return _LoginResult(
                            message="站点需要完成 Cloudflare/人机验证",
                            challenge_url=challenge_url,
                        )
                    html = etree.HTML(html_text) if html_text else None

            if html is None:
                return _LoginResult(message="解析网页源码失败")
            username_xpath, password_xpath = CookieHelper._find_login_fields(html)

            if not username_xpath or not password_xpath:
                try:
                    page.wait_for_selector("xpath=//input[@type='password']", timeout=5000)
                except Exception:
                    pass
                latest_text = CookieHelper.get_page_content(page)
                page_url = getattr(page, "url", "") or url
                if latest_text:
                    challenge_url = self._challenge_url(latest_text, page_url)
                    if challenge_url:
                        return _LoginResult(
                            message="站点需要完成 Cloudflare/人机验证",
                            challenge_url=challenge_url,
                        )
                    html_text = latest_text
                    html = etree.HTML(latest_text) or html
                    if html is not None:
                        username_xpath, password_xpath = CookieHelper._find_login_fields(html)

            if not username_xpath:
                return _LoginResult(message="未找到用户名输入框，登录表单字段无法识别")
            if not password_xpath:
                return _LoginResult(message="未找到密码输入框，登录表单字段无法识别")

            otp_code = TwoFactorAuth(two_step_code).get_code()
            twostep_xpath = CookieHelper._first_xpath(html, "twostep") if otp_code else None
            captcha_xpath, captcha_img_url = CookieHelper._find_captcha_source(html)
            if captcha_xpath and not captcha_img_url:
                return _LoginResult(message="检测到验证码输入框，但未找到验证码图片")
            submit_xpath = CookieHelper._first_xpath(html, "submit")
            if not submit_xpath:
                return _LoginResult(message="未找到登录按钮，请在登录页提供可提交的按钮")

            try:
                page.wait_for_selector(submit_xpath)
                page.fill(username_xpath, username)
                page.fill(password_xpath, password)
                for xpath in CookieHelper._SITE_LOGIN_XPATH.get("remember", []):
                    remember_element = page.query_selector(xpath)
                    if not remember_element:
                        continue
                    try:
                        checked = remember_element.get_attribute("aria-checked")
                        if checked is None:
                            checked = "true" if remember_element.is_checked() else "false"
                        if checked != "true":
                            remember_element.click(timeout=3000)
                        break
                    except Exception as error:
                        logger.warning(f"勾选记住登录选项失败：{str(error)}，尝试下一候选")
                if twostep_xpath:
                    page.fill(twostep_xpath, otp_code)

                if captcha_xpath and captcha_img_url:
                    captcha_element = page.query_selector(captcha_xpath)
                    if captcha_element is None or captcha_element.is_visible():
                        captcha = ""
                        for attempt in range(3):
                            current_text = CookieHelper.get_page_content(page)
                            current_html = etree.HTML(current_text) if current_text else html
                            if current_html is None:
                                current_html = html
                            if current_html is None:
                                continue
                            current_xpath, current_image = CookieHelper._find_captcha_source(current_html)
                            captcha_xpath = current_xpath or captcha_xpath
                            captcha_img_url = current_image or captcha_img_url
                            code_url = urljoin(getattr(page, "url", "") or url, captcha_img_url)
                            cookie = CookieHelper.parse_cookies(page.context.cookies()).strip()
                            ua = CookieHelper._page_user_agent(page) or init_ua or ""
                            captcha = OcrHelper().get_captcha_text(
                                image_url=code_url,
                                cookie=cookie,
                                ua=ua,
                            )
                            if captcha:
                                logger.info("验证码已完成识别，第 %s/%s 次尝试", attempt + 1, 3)
                                break
                            if attempt < 2:
                                CookieHelper._refresh_captcha(page, current_html)
                                time.sleep(0.5)
                        if not captcha:
                            return _LoginResult(
                                message="验证码识别失败，已尝试 3 次，请手动刷新验证码后重试"
                            )
                        page.fill(captcha_xpath, captcha)

                CookieHelper._click_with_fallback(page, submit_xpath)
                try:
                    page.wait_for_load_state("networkidle", timeout=30 * 1000)
                except Exception:
                    pass
            except Exception as error:
                logger.error(f"仿真登录失败：{str(error)}")
                return _LoginResult(message=f"仿真登录失败：{str(error)}")

            current_url = (getattr(page, "url", "") or "").lower()
            if "verify" in current_url:
                if not otp_code:
                    return _LoginResult(message="站点要求二次验证码，请提供二步验证码或密钥")
                verify_text = CookieHelper.get_page_content(page)
                verify_html = etree.HTML(verify_text) if verify_text else None
                verify_xpath = (
                    CookieHelper._first_xpath(verify_html, "twostep")
                    if verify_html is not None
                    else None
                )
                if verify_xpath:
                    try:
                        page.fill(verify_xpath, TwoFactorAuth(two_step_code).get_code())
                        CookieHelper._click_with_fallback(page, submit_xpath)
                        try:
                            page.wait_for_load_state("networkidle", timeout=30 * 1000)
                        except Exception:
                            pass
                    except Exception as error:
                        logger.error(f"二次验证码输入失败：{str(error)}")
                        return _LoginResult(message=f"二次验证码输入失败：{str(error)}")

            first_failure_html: Optional[str] = None
            for index in range(3):
                if index:
                    time.sleep(2)
                latest_text = CookieHelper.get_page_content(page)
                if not latest_text:
                    continue
                page_url = getattr(page, "url", "") or url
                challenge_url = self._challenge_url(latest_text, page_url)
                if challenge_url:
                    return _LoginResult(
                        message="站点需要完成 Cloudflare/人机验证",
                        challenge_url=challenge_url,
                    )
                if SiteUtils.is_logged_in(latest_text):
                    cookie = CookieHelper.parse_cookies(page.context.cookies()).strip()
                    cookie = cookie.rstrip(";").strip()
                    if not cookie:
                        return _LoginResult(message="登录成功但未获取到 Cookie")
                    ua = CookieHelper._page_user_agent(page) or init_ua or ""
                    return _LoginResult(cookie=cookie, ua=ua, message="")
                if first_failure_html is None:
                    first_failure_html = latest_text
                failure_issue = self._page_issue(latest_text, page_url)
                if failure_issue:
                    return _LoginResult(message=failure_issue)
                error_message = CookieHelper._error_message(latest_text)
                if error_message:
                    first_failure_html = latest_text
                    break

            if not first_failure_html:
                return _LoginResult(message="获取登录结果源码失败")
            issue = self._page_issue(first_failure_html, getattr(page, "url", "") or url)
            if issue:
                return _LoginResult(message=issue)
            error_message = CookieHelper._error_message(first_failure_html)
            if error_message:
                return _LoginResult(message=f"登录失败：{error_message}")
            return _LoginResult(message="登录失败：页面未提供具体原因")
        except Exception as error:
            logger.error(f"站点模拟登录异常：{str(error)}")
            return _LoginResult(message=f"模拟登录异常：{str(error)}")
        finally:
            if page is not None:
                try:
                    page.close()
                except Exception:
                    pass
            if context is not None:
                try:
                    context.close()
                except Exception:
                    pass

    @staticmethod
    def _wait_page_loaded(page: Any, timeout: int) -> None:
        """等待页面加载结束，加载超时不阻断后续登录流程。"""
        try:
            page.wait_for_load_state("networkidle", timeout=min(timeout, 15) * 1000)
        except Exception:
            pass

    @classmethod
    def _challenge_url(cls, html_text: str, page_url: str) -> Optional[str]:
        """判断页面是否处于 Cloudflare 等挑战页，并返回用于 FlareSolverr 的地址。"""
        if not cls._is_challenge_page(html_text, page_url):
            return None
        return page_url or None

    @classmethod
    def _is_challenge_page(cls, html_text: str, page_url: str = "") -> bool:
        """按标题、正文和地址特征识别人机验证挑战页。"""
        url_lowered = (page_url or "").lower()
        if any(marker in url_lowered for marker in _CHALLENGE_URL_MARKERS):
            return True
        source = html_text or ""
        lowered = source.lower()
        if any(marker in lowered for marker in _CHALLENGE_BODY_MARKERS):
            return True
        try:
            document = etree.HTML(source)
            if document is not None:
                title = " ".join(document.xpath("//title//text()")).strip().lower()
                if title and any(hint in title for hint in _CHALLENGE_TITLE_HINTS):
                    return True
        except Exception:
            return False
        return False

    @classmethod
    def _page_issue(cls, html_text: str, page_url: str) -> Optional[str]:
        """将挑战页和站点不可用页面转换为明确的失败原因。"""
        if cls._is_challenge_page(html_text, page_url):
            return "站点需要完成 Cloudflare/人机验证，无法自动登录"
        lowered = (html_text or "").lower()
        url_lowered = (page_url or "").lower()
        if any(marker in lowered or marker in url_lowered for marker in _SITE_UNAVAILABLE_MARKERS):
            return "站点不可用或域名未绑定源站，请先确认站点地址和网络状态"
        return None

    @staticmethod
    def _flaresolverr_get(
        address: str,
        url: str,
        timeout: int = 60,
        proxy_url: Optional[str] = None,
    ) -> Optional[dict]:
        """调用插件配置的 FlareSolverr 地址获取挑战页解决方案。"""
        api = str(address).strip().rstrip("/")
        if not api.lower().endswith("/v1"):
            api = f"{api}/v1"
        payload: Dict[str, Any] = {
            "cmd": "request.get",
            "url": url,
            "maxTimeout": int(timeout or 60) * 1000,
        }
        if proxy_url:
            payload["proxy"] = {"url": proxy_url}
        try:
            data = RequestUtils(
                content_type="application/json",
                timeout=max(int(timeout or 60), 30),
            ).post_json(url=api, json=payload)
            if not isinstance(data, dict) or data.get("status") != "ok":
                message = data.get("message") if isinstance(data, dict) else "无响应"
                logger.error(f"FlareSolverr 调用失败：{message}")
                return None
            solution = data.get("solution")
            if not isinstance(solution, dict):
                logger.error("FlareSolverr 未返回有效的 solution")
                return None
            return solution
        except Exception as error:
            logger.error(f"调用 FlareSolverr 异常：{str(error)}")
            return None

    @staticmethod
    def _merge_cookies(existing: List[dict], incoming: List[dict]) -> List[dict]:
        """按域名和名称合并两次 FlareSolverr 返回的 Cookie 列表。"""
        merged: Dict[Tuple[str, str], dict] = {}
        for cookie in list(existing or []) + list(incoming or []):
            if not isinstance(cookie, dict):
                continue
            name = str(cookie.get("name") or "")
            if not name:
                continue
            key = (str(cookie.get("domain") or ""), name)
            merged[key] = cookie
        return list(merged.values())

    @staticmethod
    def _cookie_header(cookies: List[dict]) -> str:
        """把 FlareSolverr Cookie 列表转换为请求头字符串。"""
        values: List[str] = []
        for cookie in cookies or []:
            if not isinstance(cookie, dict):
                continue
            name = cookie.get("name")
            value = cookie.get("value")
            if name is not None and value is not None:
                values.append(f"{name}={value}")
        return "; ".join(values)

    @staticmethod
    def _normalize_cookies(cookies: List[dict], fallback_url: str) -> List[dict]:
        """把 FlareSolverr Cookie 整理为浏览器上下文可接受的格式。"""
        normalized: List[dict] = []
        same_site_map = {"lax": "Lax", "strict": "Strict", "none": "None"}
        for cookie in cookies or []:
            if not isinstance(cookie, dict):
                continue
            name = cookie.get("name")
            value = cookie.get("value")
            if name is None or value is None:
                continue
            item: Dict[str, Any] = {"name": str(name), "value": str(value)}
            domain = cookie.get("domain")
            if domain:
                item["domain"] = str(domain)
                item["path"] = str(cookie.get("path") or "/")
            else:
                item["url"] = fallback_url
            for key in ("secure", "httpOnly"):
                if cookie.get(key) is not None:
                    item[key] = bool(cookie.get(key))
            same_site = cookie.get("sameSite")
            if same_site:
                normalized_same_site = same_site_map.get(str(same_site).lower())
                if normalized_same_site:
                    item["sameSite"] = normalized_same_site
            expires = cookie.get("expires")
            if isinstance(expires, (int, float)) and expires > 0:
                item["expires"] = float(expires)
            normalized.append(item)
        return normalized

    @classmethod
    def _add_context_cookies(cls, context: Any, cookies: List[dict], fallback_url: str) -> bool:
        """向浏览器上下文写入 FlareSolverr 返回的 Cookie。"""
        normalized = cls._normalize_cookies(cookies, fallback_url)
        if not normalized:
            return False
        try:
            context.add_cookies(normalized)
            return True
        except Exception as error:
            logger.warning(f"向浏览器写入 FlareSolverr Cookie 失败：{str(error)}")
            return False

    @staticmethod
    def get_command() -> List[Dict[str, Any]]:
        """返回插件远程命令列表。"""
        return []

    def get_api(self) -> List[Dict[str, Any]]:
        """返回插件 API 列表。"""
        return []

    def get_form(self) -> Tuple[List[dict], Dict[str, Any]]:
        """拼装插件配置页面与默认配置数据。"""
        return [
            {
                "component": "VForm",
                "content": [
                    {
                        "component": "VRow",
                        "content": [
                            {
                                "component": "VCol",
                                "props": {"cols": 12, "md": 6},
                                "content": [
                                    {
                                        "component": "VSwitch",
                                        "props": {
                                            "model": "enabled",
                                            "label": "启用插件",
                                        },
                                    }
                                ],
                            },
                            {
                                "component": "VCol",
                                "props": {"cols": 12, "md": 6},
                                "content": [
                                    {
                                        "component": "VSwitch",
                                        "props": {
                                            "model": "notify",
                                            "label": "开启通知",
                                        },
                                    }
                                ],
                            },
                        ],
                    },
                    {
                        "component": "VRow",
                        "content": [
                            {
                                "component": "VCol",
                                "props": {"cols": 12},
                                "content": [
                                    {
                                        "component": "VTextarea",
                                        "props": {
                                            "model": "siteconf",
                                            "label": "站点配置",
                                            "rows": 5,
                                            "placeholder": "每一行一个站点，配置方式：\n"
                                                           "域名domain|用户名|用户密码(|二次验证秘钥)\n",
                                        },
                                    }
                                ],
                            }
                        ],
                    },
                    {
                        "component": "VRow",
                        "content": [
                            {
                                "component": "VCol",
                                "props": {"cols": 12},
                                "content": [
                                    {
                                        "component": "VTextField",
                                        "props": {
                                            "model": "flaresolverr_url",
                                            "label": "FlareSolverr 地址（可选）",
                                            "placeholder": "例如 http://127.0.0.1:8191",
                                            "clearable": True,
                                            "persistent-hint": True,
                                            "hint": "站点出现 Cloudflare 人机验证时才自动调用；"
                                                    "留空则遇到人机验证直接失败。"
                                                    "插件只使用这里填写的地址，"
                                                    "不读取 MoviePilot 系统设置中的浏览器/FlareSolverr 配置。",
                                        },
                                    }
                                ],
                            }
                        ],
                    },
                    {
                        "component": "VRow",
                        "content": [
                            {
                                "component": "VCol",
                                "props": {"cols": 12},
                                "content": [
                                    {
                                        "component": "VAlert",
                                        "props": {
                                            "type": "info",
                                            "variant": "tonal",
                                            "text": "站点自动签到插件自动登录失败时会触发本插件更新 Cookie 和 UA。"
                                                    "支持用户名密码登录与可选二次验证秘钥。"
                                                    "配置 FlareSolverr 地址后可自动处理 Cloudflare 人机验证；"
                                                    "不是所有站点都支持，失败请手动更新。",
                                        },
                                    }
                                ],
                            }
                        ],
                    },
                ],
            }
        ], {
            "enabled": False,
            "notify": False,
            "siteconf": "",
            "flaresolverr_url": "",
        }

    def get_page(self) -> List[dict]:
        """插件没有独立详情页。"""
        return []

    def stop_service(self) -> None:
        """停止插件后台服务。"""
        return None
