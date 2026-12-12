package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	login "first/catchmail"
	"first/verification"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	baseURL      = "https://www.sohobcom.ye"
	csrfEndpoint = baseURL + "/api/auth/csrf"
)

var proxyList = []string{
	// المجموعة الأولى
	"http://xkoannpi:gcf64p2adf3p@45.38.107.97:6014",
	"http://xkoannpi:gcf64p2adf3p@198.23.243.226:6361",
	"http://xkoannpi:gcf64p2adf3p@38.154.185.97:6370",
	"http://xkoannpi:gcf64p2adf3p@198.46.161.42:5092",
	"http://xkoannpi:gcf64p2adf3p@64.137.10.153:5803",
	"http://xkoannpi:gcf64p2adf3p@104.164.49.38:7693",
	"http://xkoannpi:gcf64p2adf3p@23.26.71.145:5628",
	"http://xkoannpi:gcf64p2adf3p@104.239.107.47:5699",
	"http://xkoannpi:gcf64p2adf3p@23.27.208.120:5830",
	"http://xkoannpi:gcf64p2adf3p@23.229.19.94:8689",

	// المجموعة الثانية
	"http://ismomafn:kz2gbjz57ett@45.38.107.97:6014",
	"http://ismomafn:kz2gbjz57ett@198.23.243.226:6361",
	"http://ismomafn:kz2gbjz57ett@38.154.185.97:6370",
	"http://ismomafn:kz2gbjz57ett@198.46.161.42:5092",
	"http://ismomafn:kz2gbjz57ett@64.137.10.153:5803",
	"http://ismomafn:kz2gbjz57ett@104.164.49.38:7693",
	"http://ismomafn:kz2gbjz57ett@23.26.71.145:5628",
	"http://ismomafn:kz2gbjz57ett@104.239.107.47:5699",
	"http://ismomafn:kz2gbjz57ett@23.27.208.120:5830",
	"http://ismomafn:kz2gbjz57ett@23.229.19.94:8689",
}

var ids = []string{
	"9",  // Billing Department
	"13", // Email services
	"2",  // General Enquirers
	"18", // Network Support
	"20", // Odoo implementation/development requests
	"15", // Request Trail Service
	"17", // Security Support
	"16", // Technical support
	"7",  // Virtual Data Center
	"5",  // Virtual Private Servers
	"11", // Web hosting
	"19", // Whmcs issues and requests
}

type CSRFResponse struct {
	CSRFToken string `json:"csrfToken"`
}

func fetchCSRFToken(client *http.Client) (string, error) {
	req, err := http.NewRequest(http.MethodGet, csrfEndpoint, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("unexpected csrf status: %d", resp.StatusCode)
	}

	for _, c := range resp.Cookies() {
		if c.Name == "client_csrf" && c.Value != "" {
			return c.Value, nil
		}
	}

	var csrfResp CSRFResponse
	if err := json.NewDecoder(resp.Body).Decode(&csrfResp); err != nil {
		return "", err
	}
	if csrfResp.CSRFToken == "" {
		return "", fmt.Errorf("empty csrfToken in response")
	}

	return csrfResp.CSRFToken, nil
}

func run() {
	file, _ := os.OpenFile("log.txt", os.O_CREATE|os.O_RDWR|os.O_APPEND, 0777)
	multiIO := io.MultiWriter(os.Stdout, file)
	log := slog.New(slog.NewTextHandler(multiIO, nil))
	accounts, _ := os.OpenFile("a.txt", os.O_RDONLY, 0777)

	client := &http.Client{
		Timeout: 60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	scanner := bufio.NewScanner(accounts)
	if err := scanner.Err(); err != nil {
		log.Error("request failed",
			"request", "scanner",
			"status", 400,
			"reason", err)
		return
	}
	for scanner.Scan() {
		email := scanner.Text()
		csrf, err := fetchCSRFToken(client)
		if err != nil {
			log.Error("request failed",
				"request", email,
				"status", 400,
				"reason", err)
			continue
		}
		result, err := login.Login(context.Background(), client, email, "2ZVupiH)xxcC+n3", csrf)
		if err != nil {
			log.Error("request failed",
				"request", email,
				"status", 401,
				"reason", err)
			continue
		}

		err = login.CreateTicket(context.Background(), client, payloadTackit(result.UserID), result.ResponseCookies["auth-session"].Value, csrf)
		if err != nil {
			log.Error("request failed",
				"request", email,
				"status", 402,
				"reason", err)
			continue
		}
		log.Info("request succeeded",
			"request", email,
			"status", 200,
			"reason", err)

		time.Sleep(30 * time.Second)

	}

}

func payloadTackit(clintId string) login.TicketRequest {
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(ids))))
	return login.TicketRequest{
		ClientID: clintId,
		Subject:  "إشعار بوجود ملاحظات أمنية على منصة سُحبكم",
		Message: `مرحباً فريق سُحبكم،
تحية طيبة،
أنا مهندس برمجيات، وخلال تجربتي لمنصتكم وإجرائي بعض الاختبارات التقنية عليها، رصدت عدداً من نقاط الضعف والمشكلات الأمنية التي قد تؤثر في موثوقية المنصة واستقرارها، وقد تتيح إساءة استخدام بعض وظائف النظام.
وبما أن منصتكم تُقدَّم بوصفها خدمة استضافة محلية، فمن المهم أن تتمتع بأعلى مستويات الحماية والموثوقية؛ إذ يتوقع العملاء من هذا النوع من الخدمات حماية بياناتهم وبنيتهم التحتية، إلى جانب ضمان استمرارية الخدمة. وقد يؤدي استغلال هذه الثغرات إلى الإضرار بسمعة المنصة والتأثير في ثقة العملاء بها.
أجريت بعض الاختبارات العملية للتحقق من هذه المشكلات، وتأكدت من إمكانية استغلالها. لذلك فضّلت التواصل معكم لإحاطتكم علماً بها، حرصاً على أمن المنصة وحماية بنيتها التحتية، وتفادياً لأي استغلال قد يترتب عليه أثر أكبر مستقبلاً.
لدي خلفية تقنية في تطوير الأنظمة وBackend Development، ويسعدني التعاون مع فريقكم التقني لتوضيح طبيعة هذه المشكلات ومناقشة الحلول المناسبة لمعالجتها. كما يمكنني تقديم استشارة تقنية ومشاركة بعض الممارسات والحلول التي تساعد على الحد من هذه المخاطر مستقبلاً، بما يتناسب مع طبيعة خدمات الاستضافة المحلية ومتطلبات عملائها.
إذا كان لديكم اهتمام بمناقشة الأمر، فسيسعدني التواصل مع الشخص أو الفريق المسؤول عن الجانب التقني لديكم.
مع خالص التقدير،
https://t.me/CobraaSupport
للتواصل على تلجرام`,
		Priority:     "High",
		DepartmentID: ids[n.Int64()],
		Lang:         "ar",
	}
}

func startA(ctx *gin.Context) {
	go sendTicket()
	ctx.JSON(200, gin.H{
		"mesaage": "s",
	})
}

func getLogs(ctx *gin.Context) {
	data, err := os.ReadFile("log.txt")
	if err != nil {
		ctx.JSON(500, gin.H{
			"ERR": err.Error(),
		})
		return
	}

	ctx.Data(200, "text/plain; charset=utf-8", data)
}
func sendVerification() {
	client := &http.Client{
		Timeout: 60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	logfile, _ := os.OpenFile("log.txt", os.O_CREATE|os.O_RDWR|os.O_APPEND, 0777)
	multiIO := io.MultiWriter(os.Stdout, logfile)
	log := slog.New(slog.NewTextHandler(multiIO, nil))

	file, _ := os.Open("a.txt")

	// قناة المهام
	jobs := make(chan string)

	// قناة النتائج

	var wg sync.WaitGroup

	// Fan-Out: تشغيل 20 Worker
	for i := 1; i <= len(proxyList); i++ {
		wg.Add(1)

		go sendTicketWorker(client, proxyList[i-1], log, jobs, &wg)
	}

	// قراءة الملف وتوزيع المهام
	go func() {
		defer close(jobs)

		scanner := bufio.NewScanner(file)

		for scanner.Scan() {
			email := scanner.Text()

			if email == "" {
				continue
			}

			jobs <- email
		}

		if err := scanner.Err(); err != nil {
			fmt.Println("File reading error:", err)
		}
	}()

	// إغلاق النتائج بعد انتهاء جميع Workers
	go func() {
		wg.Wait()
	}()
}

func worker(
	client *http.Client,
	proxy string,
	log *slog.Logger,
	jobs <-chan string,
	wg *sync.WaitGroup,
) {
	defer wg.Done()

	for email := range jobs {

		csrf, err := fetchCSRFToken(client)
		proxyClint, _ := newClientWithProxy(proxy, 60*time.Second)
		if err != nil {
			log.Error("request failed",
				"request", email,
				"status", 400,
				"reason", err)
			continue
		}
		result, err := login.Login(context.Background(), client, email, "2ZVupiH)xxcC+n3", csrf)
		if err != nil {
			log.Error("request failed",
				"request", email,
				"status", 401,
				"reason", err)
			continue
		}
		err = verification.VerificationLifeCycle(context.Background(), proxyClint, email, result.ResponseCookies["auth-session"].Value, csrf, log)
		if err != nil {
			log.Error("request failed",
				"request", email,
				"status", 401,
				"reason", err)
			continue
		}
	}
}

func sendTicketWorker(client *http.Client,
	proxy string,
	log *slog.Logger,
	jobs <-chan string,
	wg *sync.WaitGroup,
) {
	defer wg.Done()

	for email := range jobs {
		proxyClint, _ := newClientWithProxy(proxy, 60*time.Second)
		csrf, err := fetchCSRFToken(proxyClint)

		if err != nil {
			log.Error("request failed",
				"request", email,
				"status", 400,
				"reason", err)
			continue
		}
		result, err := login.Login(context.Background(), proxyClint, email, "2ZVupiH)xxcC+n3", csrf)
		if err != nil {
			log.Error("request failed",
				"request", email,
				"status", 401,
				"reason", err)
			continue
		}
		err = login.CreateTicket(context.Background(), proxyClint, payloadTackit(result.UserID), result.ResponseCookies["auth-session"].Value, csrf)
		if err != nil {
			log.Error("request failed",
				"request", email,
				"status", 402,
				"reason", err)
			continue
		}
		log.Info("request succeeded",
			"request", email,
			"status", 200,
			"reason", err)

		time.Sleep(30 * time.Second)
	}
}

func sendTicket() {
	client := &http.Client{
		Timeout: 60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	logfile, _ := os.OpenFile("log.txt", os.O_CREATE|os.O_RDWR|os.O_APPEND, 0777)
	multiIO := io.MultiWriter(os.Stdout, logfile)
	log := slog.New(slog.NewTextHandler(multiIO, nil))

	file, _ := os.Open("a.txt")

	// قناة المهام
	jobs := make(chan string)

	// قناة النتائج

	var wg sync.WaitGroup

	// Fan-Out: تشغيل 20 Worker
	for i := 1; i <= len(proxyList); i++ {
		wg.Add(1)

		go sendTicketWorker(client, proxyList[i-1], log, jobs, &wg)
	}

	// قراءة الملف وتوزيع المهام
	go func() {
		defer close(jobs)

		scanner := bufio.NewScanner(file)

		for scanner.Scan() {
			email := scanner.Text()

			if email == "" {
				continue
			}

			jobs <- email
		}

		if err := scanner.Err(); err != nil {
			fmt.Println("File reading error:", err)
		}
	}()

	// إغلاق النتائج بعد انتهاء جميع Workers
	go func() {
		wg.Wait()
	}()
}

func uploadHandler(c *gin.Context) {
	// "file" هو اسم الحقل في الـ multipart form
	fileHeader, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error":   "file field is required",
		})
		return
	}

	src, err := fileHeader.Open()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   "cannot open uploaded file",
		})
		return
	}
	defer src.Close()

	// إنشاء/كتابة الملف باسم a.txt
	dst, err := os.Create("a.txt")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   fmt.Sprintf("cannot create file: %v", err),
		})
		return
	}
	defer dst.Close()

	written, err := io.Copy(dst, src)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"error":   fmt.Sprintf("cannot write file: %v", err),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success":     true,
		"filename":    "a.txt",
		"bytes":       written,
		"original":    fileHeader.Filename,
		"contentType": fileHeader.Header.Get("Content-Type"),
	})
}

func main() {
	app := gin.Default()
	app.GET("/startATT", startA)
	app.GET("/log", getLogs)
	app.POST("/upload", uploadHandler)
	app.Run(":8080")

}

func newClientWithProxy(proxyURL string, timeout time.Duration) (*http.Client, error) {
	u, err := url.Parse(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("parse proxy url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported proxy scheme: %s", u.Scheme)
	}

	transport := &http.Transport{
		Proxy:               http.ProxyURL(u),
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     90 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
	}

	if timeout == 0 {
		timeout = 60 * time.Second
	}
	return &http.Client{Timeout: timeout, Transport: transport}, nil
}
