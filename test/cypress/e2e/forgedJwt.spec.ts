describe('/', () => {
  describe('unsigned JWT', () => {
    it('should not accept an unsigned token with email jwtn3d@juice-sh.op in the payload', () => {
      const token = 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJkYXRhIjp7ImVtYWlsIjoiand0bjNkQGp1aWNlLXNoLm9wIn0sImlhdCI6MTUwODYzOTYxMiwiZXhwIjo5OTk5OTk5OTk5fQ.'
      cy.window().then(() => {
        localStorage.setItem('token', token)
      })
      cy.visit('/')
      cy.request({ url: '/api/Users', headers: { Authorization: `Bearer ${token}` }, failOnStatusCode: false }).its('status').should('eq', 401)
    })
  })

  describe('JWT HMAC-signed with public RSA key', () => {
    it('should not accept a token HMAC-signed with public RSA key with email rsa_lord@juice-sh.op in the payload', () => {
      const token = 'eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJkYXRhIjp7ImVtYWlsIjoicnNhX2xvcmRAanVpY2Utc2gub3AifSwiaWF0IjoxNTgzMDM3NzExfQ.gShXDT5TrE5736mpIbfVDEcQbLfteJaQUG7Z0PH8Xc8'
      cy.window().then(() => {
        localStorage.setItem('token', token)
      })
      cy.visit('/#/')
      cy.request({ url: '/api/Users', headers: { Authorization: `Bearer ${token}` }, failOnStatusCode: false }).its('status').should('eq', 401)
    })
  })

  describe('JWT signed with formerly leaked private key', () => {
    it('should not accept an RS256-signed token with email cloud-admin@juice-sh.op signed with the leaked private key', () => {
      const token = 'eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJkYXRhIjp7ImVtYWlsIjoiY2xvdWQtYWRtaW5AanVpY2Utc2gub3AifSwiaWF0IjoxNzgzNTg3MDc1fQ.o1ghEUyLemmv982A2CW_w_RLh9FDYOx1GxU-_GeyEwfO8vBKIa-Ubh1bmdmP_WmySrekzy_0zfII-wjmj_e_6hKvZz0IDR_EyfDjCmYVzu8YdgQSNNZXu3_kLdXEKjJirXU5bPUdUIiR2GoMcOAXQouna3RAn4rkR90rDJeNblU'
      cy.window().then(() => {
        localStorage.setItem('token', token)
      })
      cy.visit('/#/')
      cy.request({ url: '/api/Users', headers: { Authorization: `Bearer ${token}` }, failOnStatusCode: false }).its('status').should('eq', 401)
    })
  })
})
