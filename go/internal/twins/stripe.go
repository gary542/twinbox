package twins

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

func (e *Engine) handleStripeREST(method, relPath string, query url.Values, body map[string]any) Result {
	parts := strings.Split(strings.Trim(relPath, "/"), "/")
	if len(parts) < 2 || parts[0] != "v1" {
		return Result{Status: http.StatusNotFound, Body: map[string]any{"error": map[string]any{"message": "Unrecognized request URL"}}}
	}
	switch parts[1] {
	case "customers":
		if len(parts) == 2 {
			switch method {
			case http.MethodGet:
				return e.StripeListCustomers()
			case http.MethodPost:
				return e.StripeCreateCustomer(body)
			}
		}
	case "charges":
		if len(parts) == 2 {
			switch method {
			case http.MethodGet:
				limit := 100
				if ls := query.Get("limit"); ls != "" {
					if n, err := strconv.Atoi(ls); err == nil && n > 0 {
						limit = n
					}
				}
				return e.StripeListCharges(query.Get("customer"), limit)
			case http.MethodPost:
				return e.StripeCreateCharge(body)
			}
		} else if len(parts) == 3 && method == http.MethodGet {
			return e.StripeGetCharge(parts[2])
		}
	case "refunds":
		if len(parts) == 2 {
			switch method {
			case http.MethodGet:
				return e.StripeListRefunds()
			case http.MethodPost:
				return e.StripeCreateRefund(body)
			}
		}
	}
	return Result{Status: http.StatusNotFound, Body: map[string]any{"error": map[string]any{"message": "Unrecognized request URL"}}}
}

func (e *Engine) StripeListCustomers() Result {
	data := []map[string]any{}
	err := e.Store.WithDB(func(db *sql.DB) error {
		rows, err := db.Query(`SELECT id, email, name, metadata_json, created_at FROM stripe_customers ORDER BY created_at ASC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, email, name, metaJSON, createdAt string
			if err := rows.Scan(&id, &email, &name, &metaJSON, &createdAt); err != nil {
				return err
			}
			meta := map[string]any{}
			_ = json.Unmarshal([]byte(metaJSON), &meta)
			data = append(data, map[string]any{
				"id":         id,
				"object":     "customer",
				"email":      email,
				"name":       name,
				"metadata":   meta,
				"created_at": createdAt,
			})
		}
		return rows.Err()
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return Result{Status: http.StatusOK, Body: map[string]any{"object": "list", "data": data}}
}

func (e *Engine) StripeCreateCustomer(body map[string]any) Result {
	id := asString(body, "id")
	if id == "" {
		id = "cus_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:14]
	}
	email := asString(body, "email")
	name := asString(body, "name")
	meta := map[string]any{}
	if m, ok := body["metadata"].(map[string]any); ok {
		meta = m
	}
	metaBytes, _ := json.Marshal(meta)
	now := time.Now().UTC().Format(time.RFC3339)

	err := e.Store.WithDB(func(db *sql.DB) error {
		_, err := db.Exec(`INSERT INTO stripe_customers (id, email, name, metadata_json, created_at) VALUES (?, ?, ?, ?, ?)`,
			id, email, name, string(metaBytes), now)
		return err
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return Result{
		Status: http.StatusCreated,
		Body: map[string]any{
			"id":         id,
			"object":     "customer",
			"email":      email,
			"name":       name,
			"metadata":   meta,
			"created_at": now,
		},
	}
}

func (e *Engine) StripeListCharges(customer string, limit int) Result {
	if limit <= 0 {
		limit = 100
	}
	data := []map[string]any{}
	err := e.Store.WithDB(func(db *sql.DB) error {
		var rows *sql.Rows
		var err error
		if customer != "" {
			rows, err = db.Query(`SELECT id, customer_id, amount, amount_refunded, currency, status, description, metadata_json, created_at FROM stripe_charges WHERE customer_id=? ORDER BY created_at DESC LIMIT ?`, customer, limit)
		} else {
			rows, err = db.Query(`SELECT id, customer_id, amount, amount_refunded, currency, status, description, metadata_json, created_at FROM stripe_charges ORDER BY created_at DESC LIMIT ?`, limit)
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			ch, err := scanStripeCharge(rows)
			if err != nil {
				return err
			}
			data = append(data, ch)
		}
		return rows.Err()
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return Result{Status: http.StatusOK, Body: map[string]any{"object": "list", "data": data}}
}

func (e *Engine) StripeGetCharge(id string) Result {
	var ch map[string]any
	err := e.Store.WithDB(func(db *sql.DB) error {
		row := db.QueryRow(`SELECT id, customer_id, amount, amount_refunded, currency, status, description, metadata_json, created_at FROM stripe_charges WHERE id=?`, id)
		var cid, curr, status, desc, metaJSON, createdAt string
		var amount, amountRefunded int64
		var chID string
		if err := row.Scan(&chID, &cid, &amount, &amountRefunded, &curr, &status, &desc, &metaJSON, &createdAt); err != nil {
			return err
		}
		meta := map[string]any{}
		_ = json.Unmarshal([]byte(metaJSON), &meta)
		ch = map[string]any{
			"id":              chID,
			"object":          "charge",
			"customer":        cid,
			"customer_id":     cid,
			"amount":          amount,
			"amount_refunded": amountRefunded,
			"refunded":        amountRefunded >= amount && amount > 0,
			"currency":        curr,
			"status":          status,
			"description":     desc,
			"metadata":        meta,
			"created_at":      createdAt,
		}
		return nil
	})
	if err == sql.ErrNoRows {
		return Result{Status: http.StatusNotFound, Body: map[string]any{"error": map[string]any{"code": "resource_missing", "message": "No such charge: " + id}}}
	}
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return Result{Status: http.StatusOK, Body: ch}
}

func (e *Engine) StripeCreateCharge(body map[string]any) Result {
	amount, ok := asInt64(body, "amount")
	if !ok || amount <= 0 {
		return Result{Status: http.StatusBadRequest, Body: map[string]any{"error": map[string]any{"code": "parameter_invalid_integer", "message": "amount must be a positive integer"}}}
	}
	id := asString(body, "id")
	if id == "" {
		id = "ch_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:14]
	}
	customer := asString(body, "customer")
	if customer == "" {
		customer = asString(body, "customer_id")
	}
	currency := strings.ToLower(asString(body, "currency"))
	if currency == "" {
		currency = "usd"
	}
	description := asString(body, "description")
	meta := map[string]any{}
	if m, ok := body["metadata"].(map[string]any); ok {
		meta = m
	}
	metaBytes, _ := json.Marshal(meta)
	now := time.Now().UTC().Format(time.RFC3339)

	err := e.Store.WithDB(func(db *sql.DB) error {
		_, err := db.Exec(`INSERT INTO stripe_charges (id, customer_id, amount, amount_refunded, currency, status, description, metadata_json, created_at) VALUES (?, ?, ?, 0, ?, 'succeeded', ?, ?, ?)`,
			id, customer, amount, currency, description, string(metaBytes), now)
		return err
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return Result{
		Status: http.StatusCreated,
		Body: map[string]any{
			"id":              id,
			"object":          "charge",
			"customer":        customer,
			"customer_id":     customer,
			"amount":          amount,
			"amount_refunded": int64(0),
			"refunded":        false,
			"currency":        currency,
			"status":          "succeeded",
			"description":     description,
			"metadata":        meta,
			"created_at":      now,
		},
	}
}

func (e *Engine) StripeListRefunds() Result {
	data := []map[string]any{}
	err := e.Store.WithDB(func(db *sql.DB) error {
		rows, err := db.Query(`SELECT id, charge_id, amount, currency, reason, status, metadata_json, created_at FROM stripe_refunds ORDER BY created_at DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, chargeID, currency, reason, status, metaJSON, createdAt string
			var amount int64
			if err := rows.Scan(&id, &chargeID, &amount, &currency, &reason, &status, &metaJSON, &createdAt); err != nil {
				return err
			}
			meta := map[string]any{}
			_ = json.Unmarshal([]byte(metaJSON), &meta)
			data = append(data, map[string]any{
				"id":         id,
				"object":     "refund",
				"charge":     chargeID,
				"charge_id":  chargeID,
				"amount":     amount,
				"currency":   currency,
				"reason":     reason,
				"status":     status,
				"metadata":   meta,
				"created_at": createdAt,
			})
		}
		return rows.Err()
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return Result{Status: http.StatusOK, Body: map[string]any{"object": "list", "data": data}}
}

func (e *Engine) StripeCreateRefund(body map[string]any) Result {
	chargeID := asString(body, "charge")
	if chargeID == "" {
		chargeID = asString(body, "charge_id")
	}
	if chargeID == "" {
		return Result{Status: http.StatusBadRequest, Body: map[string]any{"error": map[string]any{"code": "parameter_missing", "message": "Missing required param: charge"}}}
	}
	reqAmount, hasAmount := asInt64(body, "amount")
	reason := asString(body, "reason")
	now := time.Now().UTC().Format(time.RFC3339)

	var outErrResult *Result
	var refundObj map[string]any

	err := e.Store.WithTx(func(tx *sql.Tx) error {
		var chargeAmount, amountRefunded int64
		var currency string
		err := tx.QueryRow(`SELECT amount, amount_refunded, currency FROM stripe_charges WHERE id=?`, chargeID).Scan(&chargeAmount, &amountRefunded, &currency)
		if err == sql.ErrNoRows {
			outErrResult = &Result{
				Status: http.StatusNotFound,
				Body:   map[string]any{"error": map[string]any{"code": "resource_missing", "message": "No such charge: " + chargeID}},
			}
			return nil
		}
		if err != nil {
			return err
		}

		remaining := chargeAmount - amountRefunded
		if remaining <= 0 {
			outErrResult = &Result{
				Status: http.StatusBadRequest,
				Body:   map[string]any{"error": map[string]any{"code": "charge_already_refunded", "message": "Charge " + chargeID + " has already been refunded."}},
			}
			return nil
		}

		refundAmt := remaining
		if hasAmount {
			refundAmt = reqAmount
		}
		if refundAmt <= 0 {
			outErrResult = &Result{
				Status: http.StatusBadRequest,
				Body:   map[string]any{"error": map[string]any{"code": "amount_too_small", "message": "Refund amount must be positive."}},
			}
			return nil
		}
		if refundAmt > remaining {
			outErrResult = &Result{
				Status: http.StatusBadRequest,
				Body:   map[string]any{"error": map[string]any{"code": "amount_too_large", "message": "Refund amount exceeds remaining refundable balance."}},
			}
			return nil
		}

		refundID := "re_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:14]
		if _, err := tx.Exec(`INSERT INTO stripe_refunds (id, charge_id, amount, currency, reason, status, metadata_json, created_at) VALUES (?, ?, ?, ?, ?, 'succeeded', '{}', ?)`,
			refundID, chargeID, refundAmt, currency, reason, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE stripe_charges SET amount_refunded = amount_refunded + ? WHERE id=?`, refundAmt, chargeID); err != nil {
			return err
		}
		refundObj = map[string]any{
			"id":         refundID,
			"object":     "refund",
			"charge":     chargeID,
			"charge_id":  chargeID,
			"amount":     refundAmt,
			"currency":   currency,
			"reason":     reason,
			"status":     "succeeded",
			"created_at": now,
		}
		return nil
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	if outErrResult != nil {
		return *outErrResult
	}
	return Result{Status: http.StatusCreated, Body: refundObj}
}

func scanStripeCharge(rows *sql.Rows) (map[string]any, error) {
	var id, cid, curr, status, desc, metaJSON, createdAt string
	var amount, amountRefunded int64
	if err := rows.Scan(&id, &cid, &amount, &amountRefunded, &curr, &status, &desc, &metaJSON, &createdAt); err != nil {
		return nil, err
	}
	meta := map[string]any{}
	_ = json.Unmarshal([]byte(metaJSON), &meta)
	return map[string]any{
		"id":              id,
		"object":          "charge",
		"customer":        cid,
		"customer_id":     cid,
		"amount":          amount,
		"amount_refunded": amountRefunded,
		"refunded":        amountRefunded >= amount && amount > 0,
		"currency":        curr,
		"status":          status,
		"description":     desc,
		"metadata":        meta,
		"created_at":      createdAt,
	}, nil
}
