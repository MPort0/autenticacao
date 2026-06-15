import express, { NextFunction, Request, Response } from "express"
import { prisma } from "../lib/prisma"
import bcrypt from "bcrypt"
import jwt from "jsonwebtoken"
import "dotenv/config"
import { authenticate, requireAdmin } from "./middlewares/auth"

const app = express()



app.use(express.json())

const JWT_SECRET = process.env.JWT_SECRET ?? "sesisenai"


// middlerae - um porteiro




app.post("/register", async (req, res) => {
    const { name, email, password, role } = req.body

    if (!name || !email || !password || !role) {
        return res.status(400).json({ error: "nome, email, senha e role são obrigatórios" })
    }

    const senhaCriptografada = await bcrypt.hash(password, 10)

    await prisma.user.create({
        data: {
            name,
            email,
            password: senhaCriptografada,
            role
        }
    })
    return res.status(201).json({ menssage: "Cadastrado com sucesso" })
})

app.post("/products", authenticate, requireAdmin, async (req, res) => {
    const { name, description, price } = req.body

    const productSalvoNoBancoDeDados = await prisma.product.create({
        data: {
            name,
            description,
            price: Number(price)
        }
    })
    res.status(201).json(productSalvoNoBancoDeDados)
})

app.get("/products", authenticate, async (req, res) => {
    const product = await prisma.product.findMany()

    res.status(200).json(product)
})



app.post("/login", async (req, res) => {
    const { email, password } = req.body
    const user = await prisma.user.findUnique({where:{email}})
    
    if (!user) {
        return res.status(400).json({ error: "Email ou senha incorretos" })
    }
    
    const temAMesmSenha = await bcrypt.compare(password, user.password)
    
    if(temAMesmSenha){
        const token = jwt.sign(
            {useId: user.id, nome: user.name, password: user.password, role: user.role},
            JWT_SECRET,
            {expiresIn: "8h"}
        )

        return res.status(200).json({ token })
    }
    
    return res.status(400).json({ error: "Email ou senha incorretos" })
})

    
app.listen(3000, () => {
    console.log("API rodando na porta 3000")
})                                                    

