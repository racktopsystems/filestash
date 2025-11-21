package plg_backend_brickstor

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go/aws/awserr"
	"github.com/aws/aws-sdk-go/service/s3/s3manager"
	"github.com/aws/smithy-go/logging"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/mickael-kerjean/filestash/server/common"

	"io"
	"os"
	"path/filepath"
	"strings"
)

// migrate to: aws-sdk-go-v2

type BsrBackend struct {
	client     *s3.Client
	uploader   *s3manager.Uploader
	Context    context.Context
	threadSize int
	timeout    time.Duration
}

var users map[string]string = map[string]string{
	"bsradmin:racktop": "SU09Y46HYNHX1HC3PESN:LXIDM1HOBOHKOHZX8921T2472H985I4LYSXJFLWN",
}

func login(user, password string) (*credentials.StaticCredentialsProvider, error) {
	if v, ok := users[fmt.Sprintf("%s:%s", user, password)]; ok {
		creds := strings.SplitN(v, ":", 2)
		if len(creds) == 2 {
			return &credentials.StaticCredentialsProvider{Value: aws.Credentials{
				AccessKeyID:     creds[0],
				SecretAccessKey: creds[1],
			}}, nil
		}
	}
	return nil, common.ErrNotAuthorized
}

func init() {
	common.Backend.Register("brickstor", BsrBackend{})
}

func (bsr BsrBackend) Init(params map[string]string, app *common.App) (common.IBackend, error) {

	endpoint := params["endpoint"]
	user := params["username"]
	password := params["password"]
	tlsCertThumb := params["cert_thumbprint"]

	if endpoint == "" {
		return nil, fmt.Errorf("endpoint is required")
	}

	cred, err := login(user, password)
	if err != nil {
		return nil, err
	}

	var timeout time.Duration
	if secs, err := strconv.Atoi(params["timeout"]); err == nil {
		timeout = time.Duration(secs) * time.Second
	}

	threadSize, err := strconv.Atoi(params["number_thread"])
	if err != nil {
		threadSize = 50
	} else if threadSize > 5000 || threadSize < 1 {
		threadSize = 2
	}

	awsCfg, err := config.LoadDefaultConfig(
		app.Context,
		config.WithRegion(string("default")),
		config.WithCredentialsProvider(cred),
		config.WithBaseEndpoint(endpoint),
		config.WithLogger(newAwsLogger(common.Log)),
		config.WithClientLogMode(aws.LogRequest), // uncomment to log aws client requests
	)
	if err != nil {
		return nil, err
	}
	t := &tls.Config{}
	if tlsCertThumb == "" {
		t.InsecureSkipVerify = true
		common.Log.Warning("plg_backend_brickstor::Init TLS certificate verification is disabled")
	} else {
		t.InsecureSkipVerify = true // required to use VerifyPeerCertificate
		t.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			sha256sum := sha256.Sum256(cert.Raw)
			sha256Thumb := hex.EncodeToString(sha256sum[:])
			if strings.EqualFold(sha256Thumb, tlsCertThumb) {
				return nil
			}
			return fmt.Errorf("certificate is not trusted; sha256 thumbprint=%s", sha256Thumb)
		}
	}
	awsCfg.HTTPClient = &http.Client{Transport: &http.Transport{
		TLSClientConfig: t,
	}}
	backend := &BsrBackend{
		client: s3.NewFromConfig(awsCfg),
		// uploader:   s3manager.NewUploader(awsSession),
		Context:    app.Context,
		threadSize: threadSize,
		timeout:    timeout,
	}
	return backend, nil
}

// type AssumeRoleWithLDAPIdentityOutput struct {
// 	_           struct{}              `type:"structure"`
// 	Credentials *ststypes.Credentials `type:"structure"`
// }

// func (bsr BsrBackend) stsAssumeRoleWithLDAP(ctx context.Context, user, pass string) (*credentials.StaticCredentialsProvider, error) {
// 	ops := bsr.client.Options()
// 	if ops.BaseEndpoint == nil {
// 		return nil, fmt.Errorf("base endpoint is required")
// 	}
// 	qry := make(url.Values)
// 	qry.Add("Action", "AssumeRoleWithLDAPIdentity")
// 	qry.Add("Username", user)
// 	qry.Add("Password", pass)
// 	u, _ := url.JoinPath(*ops.BaseEndpoint, "/?"+qry.Encode())
// 	req, err := http.NewRequest(http.MethodPost, u, nil)
// 	if err != nil {
// 		return nil, err
// 	}
// 	res, err := ops.HTTPClient.Do(req)
// 	if err != nil {
// 		return nil, err
// 	}
// 	if res.StatusCode != http.StatusOK {
// 		return nil, fmt.Errorf("login failed: %s", res.Status)
// 	}
// 	defer res.Body.Close()
// 	body, err := io.ReadAll(res.Body)
// 	if err != nil {
// 		return nil, err
// 	}
// 	var out AssumeRoleWithLDAPIdentityOutput
// 	err = xml.Unmarshal(body, &out)
// 	if err != nil {
// 		return nil, err
// 	}
// 	return &credentials.StaticCredentialsProvider{Value: aws.Credentials{
// 		AccessKeyID:     *out.Credentials.AccessKeyId,
// 		SecretAccessKey: *out.Credentials.SecretAccessKey,
// 		CanExpire:       true,
// 		Expires:         *out.Credentials.Expiration,
// 	}}, nil
// }

func (bsr BsrBackend) LoginForm() common.Form {
	return common.Form{
		Elmnts: []common.FormElement{
			{
				Name:  "type",
				Type:  "hidden",
				Value: "brickstor",
			},
			{
				Name:        "username",
				Type:        "text",
				Placeholder: "Username",
			},
			{
				Name:        "password",
				Type:        "password",
				Placeholder: "Password",
			},
			{
				Id:          "s3_endpoint",
				Name:        "endpoint",
				Type:        "text",
				Placeholder: "Endpoint",
			},
			{
				Id:          "s3_number_thread",
				Name:        "number_thread",
				Type:        "text",
				Placeholder: "Num. Thread",
			},
			{
				Id:          "s3_timeout",
				Name:        "timeout",
				Type:        "number",
				Placeholder: "List Object Timeout",
			},
			{
				Id:          "tls_cert_thumbprint",
				Name:        "cert_thumbprint",
				Type:        "text",
				Placeholder: "BrickStor TLS certificate thumbprint; if not provided verification is disabled",
			},
		},
	}
}

type RacktopHeadObjectOutput struct {
	BsrMarkings []string
}

// TODO: replace with own method which able to error ex: Head()
func (bsr BsrBackend) Meta(path string) common.Metadata {
	p := bsr.path(filepath.Clean(path))

	common.Log.Debug("plg_backend_brickstor::Meta begin bucket=%s path=%s", p.bucket, p.path)

	if p.bucket == "" {
		return common.Metadata{}
	}
	if p.path == "" {
		// TODO: this is not a valid request
		// ideally it should error, the UI should hide Meta option for buckets
		p.path = "/."
	}
	input := &s3.HeadObjectInput{
		Bucket: aws.String(p.bucket),
		Key:    aws.String(p.path),
	}
	obj, err := bsr.client.HeadObject(bsr.Context, input)
	if err != nil {
		common.Log.Debug("plg_backend_brickstor::Meta head object error=%s bucket=%s path=%s", err, p.bucket, p.path)
		awsErr, ok := err.(awserr.Error)
		if !ok {
			return common.Metadata{}
		}
		if awsErr.Code() == "NotFound" {
			return common.Metadata{}
		}
		return common.Metadata{}
	}

	attr := make(map[common.Attribute]any)
	if obj.ContentLength != nil {
		attr[common.AttrSizeBytes] = *obj.ContentLength
	}
	if obj.LastModified != nil {
		attr[common.AttrLastModified] = obj.LastModified.Unix()
	}
	return common.Metadata{
		Attributes: attr,
		Markings:   []string{"confidential"}, // FIXME: this is a mock to be removed later
	}
}

type ListObjectsV2Output struct {
	Contents       []*CustomObject `type:"list" flattened:"true"`
	CommonPrefixes []*CustomPrefix `type:"list" flattened:"true"`
}

type CustomObject struct {
	s3types.Object
	Markings []*string `type:"list"`
}

type CustomPrefix struct {
	s3types.CommonPrefix
	Markings []*string `type:"list"`
}

func (bsr BsrBackend) Ls(path string) (files []os.FileInfo, err error) {
	files = make([]os.FileInfo, 0)
	p := bsr.path(path)
	if p.bucket == "" {
		common.Log.Debug("plg_backend_brickstor::Ls buckets")
		b, err := bsr.client.ListBuckets(bsr.Context, &s3.ListBucketsInput{})
		if err != nil {
			common.Log.Debug("plg_backend_brickstor::Ls buckets error=%v", err)
			return nil, handlerAwsError(err)
		}
		for _, bucket := range b.Buckets {
			files = append(files, &common.File{
				FName: *bucket.Name,
				FType: "directory",
				FTime: bucket.CreationDate.Unix(),
			})
		}
		return files, nil
	}
	common.Log.Debug("plg_backend_brickstor::Ls bucket=%s objects path=%s", p.bucket, p.path)
	custom := newLsUnmarshalS3Middleware()
	_, err = bsr.client.ListObjectsV2(bsr.Context,
		&s3.ListObjectsV2Input{
			Bucket:    aws.String(p.bucket),
			Prefix:    aws.String(p.path),
			Delimiter: aws.String("/"),
		},
		s3.WithAPIOptions(func(s *middleware.Stack) error {
			s.Deserialize.Add(custom, middleware.After)
			return nil
		}),
	)
	if err != nil {
		return nil, handlerAwsError(err)
	}
	for i, obj := range custom.output.Contents {
		if i == 0 && *obj.Key == p.path {
			continue
		}
		var size int64 = -1
		if obj.Size != nil {
			size = *obj.Size
		}
		common.Log.Debug("plg_backend_brickstor::Ls file key=%s markings=%v", *obj.Key, obj.Markings)
		file := &common.File{
			FName:        filepath.Base(*obj.Key),
			FType:        "file",
			FTime:        obj.LastModified.Unix(),
			FSize:        size,
			WithMarkings: len(obj.Markings) > 0,
		}
		files = append(files, file)
	}
	for _, obj := range custom.output.CommonPrefixes {
		common.Log.Debug("plg_backend_brickstor::Ls dir prefix=%s markings=%v", *obj.Prefix, obj.Markings)
		dir := &common.File{
			FName:        filepath.Base(*obj.Prefix),
			FType:        "directory",
			FTime:        0,
			WithMarkings: len(obj.Markings) > 0,
		}
		files = append(files, dir)
	}
	common.Log.Debug("plg_backend_brickstor::Ls bucket=%s path=%s files=%d error=%v", p.bucket, p.path, len(files), err)
	return files, err
}

// TODO: we can send markings metadata using custom reader
// to allow UI to show on the file preview page banner like "confidential"
func (bsr BsrBackend) Cat(path string) (io.ReadCloser, error) {
	p := bsr.path(path)
	input := &s3.GetObjectInput{
		Bucket: aws.String(p.bucket),
		Key:    aws.String(p.path),
	}
	obj, err := bsr.client.GetObject(bsr.Context, input)
	if err != nil {
		return nil, handlerAwsError(err)
	}
	return obj.Body, nil
}

func (bsr BsrBackend) Mkdir(path string) error {
	p := bsr.path(path)
	if p.bucket == "" || p.path == "" {
		return common.ErrNotSupported
	}
	_, err := bsr.client.PutObject(bsr.Context, &s3.PutObjectInput{
		Bucket: aws.String(p.bucket),
		Key:    aws.String(p.path),
	})
	return handlerAwsError(err)
}

func (bsr BsrBackend) Rm(path string) error {
	p := bsr.path(path)
	if p.bucket == "" {
		return common.ErrNotFound
	}
	if p.path == "" {
		return common.ErrNotSupported // deleting a bucket is not supported
	}
	// CASE 1: remove a file
	if !strings.HasSuffix(path, "/") {
		_, err := bsr.client.DeleteObject(bsr.Context, &s3.DeleteObjectInput{
			Bucket: aws.String(p.bucket),
			Key:    aws.String(p.path),
		})
		return err
	}
	// CASE 2: remove a directory
	jobChan := make(chan S3Path, bsr.threadSize)
	errChan := make(chan error, bsr.threadSize)
	ctx, cancel := context.WithCancel(bsr.Context)
	defer cancel()
	var wg sync.WaitGroup
	for i := 1; i <= bsr.threadSize; i++ {
		wg.Add(1)
		go func() {
			for spath := range jobChan {
				if _, err := bsr.client.DeleteObject(ctx, &s3.DeleteObjectInput{
					Bucket: aws.String(spath.bucket),
					Key:    aws.String(spath.path),
				}); err != nil {
					cancel()
					errChan <- err
				}
			}
			wg.Done()
		}()
	}
	paginator := s3.NewListObjectsV2Paginator(bsr.client, &s3.ListObjectsV2Input{
		Bucket:    aws.String(p.bucket),
		Prefix:    aws.String(p.path),
		Delimiter: aws.String("/"),
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			errChan <- err
			break
		}
		for _, object := range page.Contents {
			jobChan <- S3Path{p.bucket, *object.Key}
		}
	}
	close(jobChan)
	wg.Wait()
	defer close(errChan)
	for err := range errChan {
		return handlerAwsError(err)
	}
	return nil
}

func (bsr BsrBackend) Mv(from string, to string) error {
	if from == to {
		return nil
	}
	f := bsr.path(from)
	t := bsr.path(to)

	// CASE 1: Rename a bucket
	if f.path == "" {
		return common.ErrNotSupported
	}
	// CASE 2: Rename/Move a file
	if !strings.HasSuffix(from, "/") {
		input := &s3.CopyObjectInput{
			CopySource: aws.String(fmt.Sprintf("%s/%s", f.bucket, f.path)),
			Bucket:     aws.String(t.bucket),
			Key:        aws.String(t.path),
		}
		_, err := bsr.client.CopyObject(bsr.Context, input)
		if err != nil {
			return err
		}
		_, err = bsr.client.DeleteObject(bsr.Context, &s3.DeleteObjectInput{
			Bucket: aws.String(f.bucket),
			Key:    aws.String(f.path),
		})
		return err
	}
	// CASE 3: Rename/Move a diarectory
	return common.ErrNotSupported
}

func (bsr BsrBackend) Touch(path string) error {
	p := bsr.path(path)
	input := &s3.PutObjectInput{
		Body:          strings.NewReader(""),
		ContentLength: aws.Int64(0),
		Bucket:        aws.String(p.bucket),
		Key:           aws.String(p.path),
		ContentType:   aws.String(common.GetMimeType(path)),
	}
	_, err := bsr.client.PutObject(bsr.Context, input)
	return handlerAwsError(err)
}

func (bsr BsrBackend) Save(path string, file io.Reader) error {
	p := bsr.path(path)
	if p.bucket == "" {
		return common.ErrNotValid
	}
	input := s3manager.UploadInput{
		Body:        file,
		Bucket:      aws.String(p.bucket),
		Key:         aws.String(p.path),
		ContentType: aws.String(common.GetMimeType(path)),
	}
	_, err := bsr.uploader.Upload(&input)
	return handlerAwsError(err)
}

type S3Path struct {
	bucket string
	path   string
}

func (s BsrBackend) path(p string) S3Path {
	sp := strings.Split(p, "/")
	bucket := ""
	if len(sp) > 1 {
		bucket = sp[1]
	}
	path := ""
	if len(sp) > 2 {
		path = strings.Join(sp[2:], "/")
	}
	return S3Path{
		bucket,
		path,
	}
}

func handlerAwsError(err error) error {
	if err == nil {
		return nil
	}
	if awsErr, ok := err.(awserr.Error); ok {
		switch awsErr.Code() {
		case "AccessDenied":
			return common.NewError(awsErr.Message(), http.StatusForbidden)
		case "NotFound":
			return common.ErrNotFound
		}
	}
	return err
}

type lsUnmarshalS3Middleware struct {
	output *ListObjectsV2Output
}

// implements middleware.DeserializeMiddleware
func newLsUnmarshalS3Middleware() *lsUnmarshalS3Middleware {
	return &lsUnmarshalS3Middleware{}
}

func (m *lsUnmarshalS3Middleware) ID() string {
	return "BrickStorListObjectV2UnmarshalMiddleware"
}

func (m *lsUnmarshalS3Middleware) HandleDeserialize(
	ctx context.Context,
	in middleware.DeserializeInput,
	next middleware.DeserializeHandler,
) (
	out middleware.DeserializeOutput,
	metadata middleware.Metadata,
	err error,
) {
	out, md, err := next.HandleDeserialize(ctx, in)
	if err != nil {
		return out, md, err
	}
	output := &ListObjectsV2Output{}
	resp, ok := out.RawResponse.(*smithyhttp.Response)
	if !ok {
		return out, md, fmt.Errorf("invalid response from ListObjectsV2")
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return out, md, err
	}
	if err := xml.Unmarshal(bodyBytes, output); err != nil {
		return out, md, err
	}
	// FIXME: this is a mock to be removed later
	for i, obj := range output.Contents {
		if strings.HasSuffix(*obj.Key, ".pdf") {
			output.Contents[i].Markings = []*string{aws.String("confidential")}
		}
	}
	m.output = output
	return out, md, err
}

func newAwsLogger(logger common.ILogger) logging.Logger {
	return &awsLogger{logger: logger}
}

type awsLogger struct {
	logger common.ILogger
}

func (l *awsLogger) Logf(classification logging.Classification, format string, v ...interface{}) {
	if classification == "WARN" {
		l.logger.Warning("AWS client "+format, v...)
	}
	l.logger.Debug("AWS client "+format, v...)
}
